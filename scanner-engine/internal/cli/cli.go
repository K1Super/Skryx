// Package cli 提供 Skryx 单二进制的命令入口。
// 子命令固定为 serve / shield / migrate / audit / ca / version，进程编排集中在此。
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	stdlog "log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"

	"skryx/scanner/internal/app"
	"skryx/scanner/internal/auth"
	"skryx/scanner/internal/config"
	"skryx/scanner/internal/logger"
	"skryx/scanner/internal/proxy"
	"skryx/scanner/internal/server"
	"skryx/scanner/internal/service"
	"skryx/scanner/internal/shared/audit"
	"skryx/scanner/internal/shield"
	"skryx/scanner/internal/sqlmap"
	"skryx/scanner/internal/store"
	"skryx/scanner/internal/version"
)

const usage = `Skryx 攻防一体平台

用法:
  skryx serve     启动控制面、扫描 worker、被动代理与内嵌控制台
  skryx shield    启动防护数据面（P0 为骨架，P2 启用反向代理）
  skryx service   注册/卸载/查询 serve 与 shield 系统服务
  skryx migrate   执行数据库迁移
  skryx audit     审计链操作：verify / archive
  skryx ca        生成被动代理 MITM CA
  skryx version   输出版本
`

// Run 解析子命令并返回进程退出码。无子命令时默认进入 serve，兼容旧启动方式。
func Run(args []string) int {
	if len(args) < 2 {
		return runServe(nil)
	}
	switch args[1] {
	case "serve":
		return runServe(args[2:])
	case "shield":
		return runShield(args[2:])
	case "service":
		return runService(args[2:])
	case "migrate":
		return runMigrate(args[2:])
	case "audit":
		return runAudit(args[2:])
	case "ca":
		return runCA(args[2:])
	case "version":
		fmt.Println(version.String())
		return 0
	case "help", "-h", "--help":
		fmt.Print(usage)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "未知子命令 %q\n\n%s", args[1], usage)
		return 2
	}
}

func runServe(args []string) int {
	return runServeContext(context.Background(), args)
}

// runServeContext 允许服务托管注入外部上下文；SCM 停止时与信号中断走同一条优雅关闭路径。
func runServeContext(parent context.Context, args []string) int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "配置加载失败:", err)
		return 1
	}

	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	bindHost := fs.String("bind-host", cfg.BindHost, "API/控制台监听地址，只允许回环")
	apiPort := fs.Int("api-port", cfg.APIPort, "API 服务端口")
	proxyPort := fs.Int("proxy-port", cfg.ProxyPort, "被动代理端口")
	generateCA := fs.Bool("generate-ca", false, "生成被动代理 MITM CA 证书并退出")
	showVersion := fs.Bool("version", false, "打印版本并退出")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg.BindHost = *bindHost
	cfg.APIPort = *apiPort
	cfg.ProxyPort = *proxyPort

	if *showVersion {
		fmt.Println(cfg.Version)
		return 0
	}

	log := logger.Init(cfg.LogLevel)
	defer func() { _ = log.Sync() }()

	if err := cfg.Validate(); err != nil {
		log.Fatal("配置校验失败", zap.Error(err))
	}

	// serve 负责生成 shield 本地管理令牌；shield 只读取，不自行创建。
	if _, err := shield.EnsureAdminToken(cfg.ShieldAdminTokenFile); err != nil {
		log.Fatal("初始化 shield 管理令牌失败", zap.Error(err))
	}
	log.Info("shield 管理令牌已就绪", zap.String("path", cfg.ShieldAdminTokenFile))

	if *generateCA {
		if err := proxy.GenerateCA(cfg.ProxyCACert, cfg.ProxyCAKey); err != nil {
			log.Fatal("生成 MITM CA 失败", zap.Error(err))
		}
		log.Info("MITM CA 已生成", zap.String("cert", cfg.ProxyCACert), zap.String("key", cfg.ProxyCAKey))
		fmt.Println("请将 CA 证书安装到浏览器或系统信任根，然后重启扫描引擎以启用 HTTPS MITM")
		return 0
	}

	fmt.Println("==========================================")
	fmt.Println("  Skryx Control Plane")
	fmt.Printf("  Version: %s\n", cfg.Version)
	fmt.Printf("  API: %d  Proxy: %d\n", cfg.APIPort, cfg.ProxyPort)
	fmt.Println("==========================================")

	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()

	application, err := app.New(ctx, cfg, log)
	if err != nil {
		if errors.Is(err, store.ErrSchemaOutdated) {
			log.Fatal("数据库迁移未执行或版本落后，请先运行 skryx migrate", zap.Error(err))
		}
		log.Fatal("扫描应用初始化失败", zap.Error(err))
	}

	// 管理台认证：独立连接池。serve 只监听回环，非回环配置在校验阶段已被拒绝。
	authManager, err := auth.New(ctx, auth.Options{
		DSN:            cfg.PostgreSQLDSN(),
		BindHost:       cfg.BindHost,
		SessionTTL:     time.Duration(cfg.AuthSessionTTLHours) * time.Hour,
		SessionIdle:    time.Duration(cfg.AuthSessionIdleMinutes) * time.Minute,
		MaxAttempts:    cfg.AuthMaxAttempts,
		Lockout:        time.Duration(cfg.AuthLockoutMinutes) * time.Minute,
		AllowedHosts:   cfg.AuthAllowedHosts,
		AllowedOrigins: dashboardOrigins(cfg),
		TrustedProxies: cfg.AuthTrustedProxies,
	}, log)
	if err != nil {
		log.Fatal("认证模块初始化失败", zap.Error(err))
	}
	defer authManager.Close()

	initialized, err := authManager.Initialized(ctx)
	if err != nil {
		log.Fatal("检查管理员初始化状态失败", zap.Error(err))
	}
	if !initialized {
		log.Warn("管理员尚未初始化，请在管理后台创建唯一管理员账户")
	}

	// SQLMap 子进程管理与反向代理。
	// 高危选项在 P0 删除全局开关，后续只允许一次性审批放行。
	sqlmapManager := sqlmap.NewManager("sqlmap")
	sqlmapClient := sqlmap.NewClient(sqlmapManager)
	if err := sqlmap.InitSqlMap(sqlmapManager); err != nil {
		log.Warn("SQLMap 初始化失败，相关接口不可用", zap.Error(err))
	}
	defer sqlmap.ShutdownSqlMap(sqlmapManager)

	apiAddr := net.JoinHostPort(cfg.BindHost, strconv.Itoa(cfg.APIPort))
	apiServer := &http.Server{
		Addr:              apiAddr,
		Handler:           server.New(application, sqlmapManager, sqlmapClient, authManager, log).Router(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		log.Info("API 服务已启动", zap.String("addr", apiAddr), zap.Int("port", cfg.APIPort))
		if err := apiServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("API 服务异常退出", zap.Error(err))
		}
	}()

	// 被动代理独立绑定：只允许回环，避免 MITM 端口暴露到局域网。
	proxyServer, err := proxy.Start(cfg.ProxyBindHost, cfg.ProxyPort, cfg.ProxyCACert, cfg.ProxyCAKey, log, application.RecordProxyFlow)
	if err != nil {
		log.Warn("被动代理启动失败", zap.Error(err))
	}
	if proxyServer != nil {
		defer proxyServer.Close()
	}

	go func() {
		if err := application.Start(ctx); err != nil && ctx.Err() == nil {
			log.Error("River 任务客户端退出", zap.Error(err))
		}
	}()

	<-ctx.Done()
	log.Info("正在关闭控制面...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	_ = apiServer.Shutdown(shutdownCtx)
	if proxyServer != nil {
		proxyServer.Close()
	}
	application.Shutdown(shutdownCtx)

	log.Info("控制面已停止")
	return 0
}

// runShield 启动防护数据面：站点反向代理、事件写入与本地管理口。
func runShield(args []string) int {
	return runShieldContext(context.Background(), args)
}

// runShieldContext 允许服务托管注入外部上下文。
func runShieldContext(parent context.Context, args []string) int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "配置加载失败:", err)
		return 1
	}
	fs := flag.NewFlagSet("shield", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	showVersion := fs.Bool("version", false, "打印版本并退出")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Println(cfg.Version)
		return 0
	}

	log := logger.Init(cfg.LogLevel)
	defer func() { _ = log.Sync() }()
	if err := cfg.Validate(); err != nil {
		log.Fatal("配置校验失败", zap.Error(err))
	}

	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()

	authManager, err := auth.New(ctx, auth.Options{
		DSN:            cfg.PostgreSQLDSN(),
		BindHost:       cfg.BindHost,
		SessionTTL:     time.Duration(cfg.AuthSessionTTLHours) * time.Hour,
		SessionIdle:    time.Duration(cfg.AuthSessionIdleMinutes) * time.Minute,
		MaxAttempts:    cfg.AuthMaxAttempts,
		Lockout:        time.Duration(cfg.AuthLockoutMinutes) * time.Minute,
		TrustedProxies: cfg.AuthTrustedProxies,
	}, log)
	if err != nil {
		log.Fatal("认证模块初始化失败", zap.Error(err))
	}
	defer authManager.Close()

	initialized, err := authManager.Initialized(ctx)
	if err != nil {
		log.Fatal("检查管理员初始化状态失败", zap.Error(err))
	}
	if !initialized {
		log.Fatal("管理员尚未初始化，请先启动 serve 并创建管理员")
	}

	st, err := store.Open(ctx, cfg.PostgreSQLDSN())
	if err != nil {
		if errors.Is(err, store.ErrSchemaOutdated) {
			log.Fatal("数据库迁移未执行或版本落后，请先运行 skryx migrate", zap.Error(err))
		}
		log.Fatal("连接数据库失败", zap.Error(err))
	}
	defer st.Close()

	token, err := shield.LoadAdminToken(cfg.ShieldAdminTokenFile)
	if err != nil {
		log.Fatal("shield 管理令牌不可用", zap.Error(err))
	}

	plane := shield.NewPlane(st, st, log)
	// 回放仿真请求必须携带同一令牌，避免外部流量伪装成回放绕过真实阻断。
	plane.Proxy.SetReplayToken(token)

	// TLS 数据面：静态证书目录 + 可选 ACME；SNI 严格按已验证域名路由。
	var acmeProvider *shield.ACMEProvider
	if cfg.ShieldACMEEnabled {
		provider, err := shield.NewACMEProvider(cfg.ShieldACMECacheDir, cfg.ShieldACMEEmail,
			cfg.ShieldACMEDirectory, shield.NewACMEHostPolicy(plane.Proxy))
		if err != nil {
			log.Fatal("ACME 初始化失败", zap.Error(err))
		}
		acmeProvider = provider
	}
	tlsEngine := shield.NewTLSEngine(cfg.ShieldCertDir, acmeProvider, plane.Proxy, plane.Metrics, log)
	plane.TLS = tlsEngine
	if count := tlsEngine.Refresh(); count > 0 {
		log.Info("静态证书已加载", zap.Int("count", count), zap.String("dir", cfg.ShieldCertDir))
	} else if !cfg.ShieldACMEEnabled {
		log.Warn("未发现静态证书且未启用 ACME，数据面仅以回环明文提供服务")
	}

	plane.Start(ctx, time.Duration(cfg.ShieldReloadSeconds)*time.Second)
	if err := plane.RecordRuleVersion(ctx); err != nil {
		log.Warn("记录 CRS 规则版本失败", zap.Error(err))
	} else {
		log.Info("CRS 规则已加载", zap.String("version", shield.CRSSignatureVersion()))
	}

	// 公网接入前置条件：TLS 已就绪且至少一个已验证域名；任一缺失直接退出，不降级明文。
	if cfg.ShieldPublicBinding() {
		if !tlsEngine.Active() {
			log.Fatal("公网数据面要求 TLS 已配置：请放置静态证书或启用 SHIELD_ACME_ENABLED")
		}
		routes, err := plane.Reload(ctx)
		if err != nil {
			log.Fatal("公网数据面读取站点路由失败，拒绝以空路由启动", zap.Error(err))
		}
		if routes == 0 {
			log.Fatal("公网数据面要求至少一个已验证且启用的域名")
		}
	}

	handler := http.Handler(plane.Proxy)
	if tlsEngine.Active() {
		handler = tlsEngine.HTTPHandler(handler, cfg.ShieldHTTPSPort())
	}
	dataServer := &http.Server{
		Addr:              cfg.ShieldHTTPAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	adminServer := &http.Server{
		Addr:              cfg.ShieldAdminAddr,
		Handler:           shield.AdminHandler(token, plane, cfg.Version),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	httpsServer := &http.Server{
		Addr:              cfg.ShieldHTTPSAddr,
		Handler:           plane.Proxy,
		TLSConfig:         tlsEngine.TLSConfig(),
		ErrorLog:          stdlog.New(zapLogWriter{log: log}, "", 0),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	go func() {
		log.Info("shield 数据面已启动",
			zap.String("addr", cfg.ShieldHTTPAddr), zap.Int("routes", plane.Proxy.RouteCount()),
			zap.Bool("https", tlsEngine.Active()))
		if err := dataServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("shield 数据面异常退出", zap.Error(err))
		}
	}()
	go func() {
		if !tlsEngine.Active() {
			log.Warn("TLS 材料缺失，HTTPS 数据口未启动；放置证书或启用 ACME 后重启 shield",
				zap.String("addr", cfg.ShieldHTTPSAddr), zap.String("cert_dir", cfg.ShieldCertDir))
			return
		}
		log.Info("shield HTTPS 数据面已启动",
			zap.String("addr", cfg.ShieldHTTPSAddr), zap.Bool("acme", cfg.ShieldACMEEnabled),
			zap.Int("static_certs", tlsEngine.StaticCount()))
		if err := httpsServer.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("shield HTTPS 数据面异常退出", zap.Error(err))
		}
	}()
	go func() {
		log.Info("shield 管理口已启动", zap.String("addr", cfg.ShieldAdminAddr))
		if err := adminServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("shield 管理口异常退出", zap.Error(err))
		}
	}()

	<-ctx.Done()
	log.Info("正在关闭防护数据面...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = dataServer.Shutdown(shutdownCtx)
	_ = httpsServer.Shutdown(shutdownCtx)
	_ = adminServer.Shutdown(shutdownCtx)
	plane.Close(shutdownCtx)
	log.Info("shield 已停止")
	return 0
}

const serviceUsage = `服务托管用法:
  skryx service install serve|shield    注册系统服务（Windows 需要管理员权限）
  skryx service uninstall serve|shield  停止并删除服务
  skryx service status                  查看控制面与数据面服务状态
  skryx service run serve|shield        前台运行（由 Windows SCM 调用）
`

// runService 管理系统服务：Windows 走 SCM，Linux 生成 systemd unit。
func runService(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, serviceUsage)
		return 2
	}
	switch args[0] {
	case "install", "uninstall":
		if len(args) < 2 {
			fmt.Fprint(os.Stderr, serviceUsage)
			return 2
		}
		mode, err := service.ParseMode(args[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		if args[0] == "install" {
			err = service.Install(mode)
		} else {
			err = service.Uninstall(mode)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if args[0] == "install" {
			fmt.Printf("服务 %s 已注册，使用 service status 查看状态\n", mode)
		} else {
			fmt.Printf("服务 %s 已删除\n", mode)
		}
		return 0
	case "status":
		code := 0
		for _, mode := range []string{service.ModeServe, service.ModeShield} {
			state, err := service.Status(mode)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%-6s %v\n", mode, err)
				code = 1
				continue
			}
			fmt.Printf("%-6s %s\n", mode, state)
		}
		return code
	case "run":
		if len(args) < 2 {
			fmt.Fprint(os.Stderr, serviceUsage)
			return 2
		}
		mode, err := service.ParseMode(args[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		if mode == service.ModeServe {
			err = service.Run(mode, func(ctx context.Context) int { return runServeContext(ctx, nil) })
		} else {
			err = service.Run(mode, func(ctx context.Context) int { return runShieldContext(ctx, nil) })
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	default:
		fmt.Fprint(os.Stderr, serviceUsage)
		return 2
	}
}

func runMigrate(args []string) int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "配置加载失败:", err)
		return 1
	}
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, "配置校验失败:", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := store.Migrate(ctx, cfg.PostgreSQLDSN()); err != nil {
		fmt.Fprintln(os.Stderr, "数据库迁移失败:", err)
		return 1
	}
	latest, err := store.LatestVersion()
	if err != nil {
		fmt.Fprintln(os.Stderr, "读取迁移版本失败:", err)
		return 1
	}
	fmt.Printf("数据库迁移完成，当前版本 %d\n", latest)
	return 0
}

func runAudit(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: skryx audit verify | skryx audit archive [flags]")
		return 2
	}
	switch args[0] {
	case "verify":
		return runAuditVerify(args[1:])
	case "archive":
		return runAuditArchive(args[1:])
	default:
		fmt.Fprintln(os.Stderr, "用法: skryx audit verify | skryx audit archive [flags]")
		return 2
	}
}

func runAuditVerify(args []string) int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "配置加载失败:", err)
		return 1
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, "配置校验失败:", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool, err := pgxpool.New(ctx, cfg.PostgreSQLDSN())
	if err != nil {
		fmt.Fprintln(os.Stderr, "连接数据库失败:", err)
		return 1
	}
	defer pool.Close()

	report, err := audit.Verify(ctx, pool)
	if err != nil {
		fmt.Fprintln(os.Stderr, "审计链校验失败:", err)
		return 1
	}
	fmt.Printf("审计链校验通过：事件 %d 条，最后序号 %d，锚点 %d 个\n",
		report.Events, report.LastSeq, report.Anchors)
	return 0
}

// runAuditArchive 导出指定时间点之前的审计事件并写锚点，不删除数据。
func runAuditArchive(args []string) int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "配置加载失败:", err)
		return 1
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, "配置校验失败:", err)
		return 1
	}
	fs := flag.NewFlagSet("audit archive", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	beforeDays := fs.Int("before-days", 90, "归档多少天前的事件（1-3650）")
	beforeRaw := fs.String("before", "", "归档该时间点之前的事件（RFC3339，优先于 -before-days）")
	outDir := fs.String("out", "./data/audit-archive", "归档目录")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	before := time.Now().AddDate(0, 0, -*beforeDays)
	if *beforeDays < 1 || *beforeDays > 3650 {
		fmt.Fprintln(os.Stderr, "before-days 必须在 1-3650 之间")
		return 2
	}
	if raw := strings.TrimSpace(*beforeRaw); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			fmt.Fprintln(os.Stderr, "before 必须为 RFC3339 时间")
			return 2
		}
		before = parsed
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	pool, err := pgxpool.New(ctx, cfg.PostgreSQLDSN())
	if err != nil {
		fmt.Fprintln(os.Stderr, "连接数据库失败:", err)
		return 1
	}
	defer pool.Close()

	report, err := audit.Archive(ctx, pool, before, *outDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "审计归档失败:", err)
		return 1
	}
	if report.Events == 0 {
		fmt.Println("没有需要归档的审计事件")
		return 0
	}
	fmt.Printf("审计归档完成：%d 条（seq %d-%d），文件 %s，锚点 seq %d，SHA-256 %s\n",
		report.Events, report.FromSeq, report.ToSeq, report.File, report.AnchorSeq, report.SHA256)
	return 0
}

func runCA(args []string) int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "配置加载失败:", err)
		return 1
	}
	if err := proxy.GenerateCA(cfg.ProxyCACert, cfg.ProxyCAKey); err != nil {
		fmt.Fprintln(os.Stderr, "生成 MITM CA 失败:", err)
		return 1
	}
	fmt.Println("MITM CA 已生成:", cfg.ProxyCACert)
	return 0
}

// dashboardOrigins 汇总本地管理后台来源，允许通过环境变量追加自定义端口或域名。
func dashboardOrigins(cfg *config.Config) []string {
	origins := []string{
		fmt.Sprintf("http://localhost:%d", cfg.DashboardPort),
		fmt.Sprintf("http://127.0.0.1:%d", cfg.DashboardPort),
		fmt.Sprintf("http://localhost:%d", cfg.APIPort),
		fmt.Sprintf("http://127.0.0.1:%d", cfg.APIPort),
	}
	return append(origins, cfg.AuthAllowedOrigins...)
}

// zapLogWriter 把 http.Server 的标准日志（含 TLS 握手失败）转入结构化日志。
// 公网 SNI 扫描会持续触发握手失败，因此按 debug 级别记录，异常趋势看指标。
type zapLogWriter struct {
	log *zap.Logger
}

func (w zapLogWriter) Write(data []byte) (int, error) {
	w.log.Debug("https 服务事件", zap.String("detail", strings.TrimSpace(string(data))))
	return len(data), nil
}
