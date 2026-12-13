package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"go.uber.org/zap"

	"skryx/scanner/internal/auth"
	"skryx/scanner/internal/config"
	"skryx/scanner/internal/engine"
	"skryx/scanner/internal/logger"
	"skryx/scanner/internal/proxy"
	"skryx/scanner/internal/server"
	"skryx/scanner/internal/sqlmap"
)

/**
 * Skryx 漏洞扫描引擎
 *
 * 架构：
 * - chi: HTTP API 路由
 * - koanf: 分层配置
 * - River + PostgreSQL(pgx): 任务队列与结果持久化
 * - katana: URL 发现
 * - nuclei: 模板化漏洞检测
 * - martian: 被动代理
 */
func main() {
	cfg := config.Load()

	flag.StringVar(&cfg.BindHost, "bind-host", cfg.BindHost, "API/代理监听地址")
	flag.IntVar(&cfg.APIPort, "api-port", cfg.APIPort, "API 服务端口")
	flag.IntVar(&cfg.ProxyPort, "proxy-port", cfg.ProxyPort, "被动代理端口")
	generateCA := flag.Bool("generate-ca", false, "生成被动代理 MITM CA 证书并退出")
	showVersion := flag.Bool("version", false, "打印版本并退出")
	flag.Parse()

	if *showVersion {
		fmt.Println(cfg.Version)
		return
	}

	log := logger.Init(cfg.LogLevel)
	defer func() { _ = log.Sync() }()

	if *generateCA {
		if err := proxy.GenerateCA(cfg.ProxyCACert, cfg.ProxyCAKey); err != nil {
			log.Fatal("生成 MITM CA 失败", zap.Error(err))
		}
		log.Info("MITM CA 已生成", zap.String("cert", cfg.ProxyCACert), zap.String("key", cfg.ProxyCAKey))
		fmt.Println("请将 CA 证书安装到浏览器或系统信任根，然后重启扫描引擎以启用 HTTPS MITM")
		return
	}

	fmt.Println("==========================================")
	fmt.Println("  Skryx Scanner Engine")
	fmt.Printf("  Version: %s\n", cfg.Version)
	fmt.Printf("  API: %d  Proxy: %d\n", cfg.APIPort, cfg.ProxyPort)
	fmt.Println("==========================================")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	eng, err := engine.New(ctx, cfg, log)
	if err != nil {
		log.Fatal("扫描引擎初始化失败", zap.Error(err))
	}

	// 管理台认证：独立连接池，非回环绑定前必须已完成管理员初始化，
	// 避免把扫描、攻击与流量数据暴露在未鉴权状态。
	authManager, err := auth.New(ctx, auth.Options{
		DSN:            cfg.PostgreSQLDSN(),
		BindHost:       cfg.BindHost,
		SessionTTL:     time.Duration(cfg.AuthSessionTTLHours) * time.Hour,
		MaxAttempts:    cfg.AuthMaxAttempts,
		Lockout:        time.Duration(cfg.AuthLockoutMinutes) * time.Minute,
		AllowedHosts:   cfg.AuthAllowedHosts,
		AllowedOrigins: dashboardOrigins(cfg),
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
		if !auth.IsLoopbackHost(cfg.BindHost) {
			log.Fatal("绑定非回环地址前须先完成管理员初始化，请以 127.0.0.1 启动并创建管理员",
				zap.String("bind_host", cfg.BindHost))
		}
		log.Warn("管理员尚未初始化，请在管理后台创建唯一管理员账户")
	}

	// SQLMap 子进程管理与反向代理
	sqlmapManager := sqlmap.NewManager("sqlmap")
	sqlmapClient := sqlmap.NewClient(sqlmapManager)
	if err := sqlmap.InitSqlMap(sqlmapManager); err != nil {
		log.Warn("SQLMap 初始化失败，相关接口不可用", zap.Error(err))
	}
	defer sqlmap.ShutdownSqlMap(sqlmapManager)

	apiAddr := net.JoinHostPort(cfg.BindHost, strconv.Itoa(cfg.APIPort))
	apiServer := &http.Server{
		Addr:              apiAddr,
		Handler:           server.New(eng, sqlmapManager, sqlmapClient, authManager, log).Router(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Info("API 服务已启动", zap.String("addr", apiAddr), zap.Int("port", cfg.APIPort))
		if err := apiServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("API 服务异常退出", zap.Error(err))
		}
	}()

	proxyServer, err := proxy.Start(cfg.BindHost, cfg.ProxyPort, cfg.ProxyCACert, cfg.ProxyCAKey, log, eng.RecordProxyFlow)
	if err != nil {
		log.Warn("被动代理启动失败", zap.Error(err))
	}
	if proxyServer != nil {
		defer proxyServer.Close()
	}

	go func() {
		if err := eng.Start(ctx); err != nil && ctx.Err() == nil {
			log.Error("River 任务客户端退出", zap.Error(err))
		}
	}()

	<-ctx.Done()
	log.Info("正在关闭扫描引擎...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	_ = apiServer.Shutdown(shutdownCtx)
	if proxyServer != nil {
		proxyServer.Close()
	}
	eng.Shutdown(shutdownCtx)

	log.Info("引擎已停止")
}

// dashboardOrigins 汇总本地管理后台来源，允许通过环境变量追加自定义端口或域名。
func dashboardOrigins(cfg *config.Config) []string {
	origins := []string{
		fmt.Sprintf("http://localhost:%d", cfg.DashboardPort),
		fmt.Sprintf("http://127.0.0.1:%d", cfg.DashboardPort),
	}
	return append(origins, cfg.AuthAllowedOrigins...)
}
