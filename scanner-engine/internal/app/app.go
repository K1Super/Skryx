// Package app 是应用组合根：装配存储、队列、领域服务与进程生命周期。
// 依赖方向固定为 app -> 领域服务 -> 基础设施，领域服务之间通过窄接口协作。
package app

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"go.uber.org/zap"

	"skryx/scanner/internal/alerting"
	"skryx/scanner/internal/approval"
	"skryx/scanner/internal/config"
	"skryx/scanner/internal/egress"
	"skryx/scanner/internal/events"
	"skryx/scanner/internal/evidence"
	"skryx/scanner/internal/exploit"
	"skryx/scanner/internal/flow"
	"skryx/scanner/internal/flows"
	"skryx/scanner/internal/health"
	"skryx/scanner/internal/loop"
	"skryx/scanner/internal/oast"
	"skryx/scanner/internal/offense"
	"skryx/scanner/internal/replay"
	"skryx/scanner/internal/reporting"
	"skryx/scanner/internal/scan"
	"skryx/scanner/internal/shield"
	"skryx/scanner/internal/store"
	tplindex "skryx/scanner/internal/templates"
	"skryx/scanner/internal/verify"
	"skryx/scanner/models"
)

// App 持有进程级资源与领域服务。
type App struct {
	cfg *config.Config
	log *zap.Logger

	Scan      *scan.Service
	Flow      *flow.Service
	Report    *reporting.Service
	Offense   *offense.Service
	Shield    *shield.Service
	Loop      *loop.Service
	Alerts    *alerting.Runner
	Egress    *egress.Registry
	Verify    *verify.Service
	Approvals *approval.Service
	Evidence  *evidence.Service
	Exploit   *exploit.Service
	Replay    *replay.Service
	OAST      *oast.Service
	Events    *events.Hub

	store          *store.Store
	river          *river.Client[pgx.Tx]
	flowRecorder   *flows.Recorder
	checker        *health.Checker
	egressServer   *egress.Server
	oastDNS        *oast.DNSCollector
	oastHTTP       *oast.HTTPCollector
	eventsListener *events.Listener
}

// New 建立存储、队列、模板索引与领域服务。
func New(ctx context.Context, cfg *config.Config, log *zap.Logger) (*App, error) {
	st, err := store.Open(ctx, cfg.PostgreSQLDSN())
	if err != nil {
		return nil, err
	}

	// 单实例部署下，启动时不存在合法的 running 任务；残留状态来自上次进程异常退出。
	reconciled, err := st.ReconcileRunningTasks(ctx)
	if err != nil {
		st.Close()
		return nil, fmt.Errorf("对账遗留任务失败: %w", err)
	}
	if reconciled > 0 {
		log.Warn("已将上次进程遗留的运行中任务标记为失败", zap.Int64("tasks", reconciled))
	}

	driver := riverpgxv5.New(st.Pool())
	migrator, err := rivermigrate.New(driver, nil)
	if err != nil {
		st.Close()
		return nil, fmt.Errorf("初始化 River 迁移器失败: %w", err)
	}
	if _, err := migrator.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
		st.Close()
		return nil, fmt.Errorf("River 数据库迁移失败: %w", err)
	}

	// 模板中心索引覆盖自定义与官方模板库；磁盘缓存避免每次启动重新解析上万个 YAML。
	templateIndex := tplindex.Build(cfg.TemplatesDir, cfg.OfficialTemplatesDir,
		filepath.Join(".cache", "templates-index.json"), log)
	if templateIndex.Count() == 0 {
		log.Warn("模板索引为空，模板中心与按模板扫描不可用")
	}

	// 外部二进制缺失只记录到日志：健康检查对外仅暴露聚合状态。
	for name, path := range map[string]string{"nuclei": cfg.NucleiPath, "katana": cfg.KatanaPath} {
		if info, err := os.Stat(path); err != nil || info.IsDir() || info.Size() == 0 {
			log.Warn("外部二进制不可用", zap.String("name", name), zap.String("path", path))
		}
	}

	offenseService := offense.New(st)
	egressAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.EgressPort))
	egressRegistry := egress.NewRegistry(offenseService, egressAddr, log)
	egressServer := egress.NewServer(egressRegistry, egressAddr, log)
	if err := egressServer.Start(); err != nil {
		egressRegistry.Close()
		st.Close()
		return nil, fmt.Errorf("启动出站代理失败: %w", err)
	}

	worker := scan.NewWorker(st, cfg, templateIndex, egressRegistry, log)

	workerCount := cfg.ScanWorkers
	if workerCount < 1 {
		workerCount = 1
	}
	if workerCount > 16 {
		workerCount = 16
	}

	workers := river.NewWorkers()
	river.AddWorker(workers, worker)

	client, err := river.NewClient(driver, &river.Config{
		Queues: map[string]river.QueueConfig{
			scan.QueueName: {MaxWorkers: workerCount},
		},
		Workers:         workers,
		JobTimeout:      30 * time.Minute,
		SoftStopTimeout: 2 * time.Minute,
	})
	if err != nil {
		egressServer.Close()
		egressRegistry.Close()
		st.Close()
		return nil, fmt.Errorf("初始化 River 客户端失败: %w", err)
	}

	flowRecorder := flows.NewRecorder(st, log)
	flowRecorder.Start()

	scanService := scan.New(st, client, templateIndex, offenseService, egressRegistry, cfg, log)
	flowService := flow.New(st, scanService, flow.Config{
		ProxyPort:   cfg.ProxyPort,
		ProxyCACert: cfg.ProxyCACert,
		ProxyCAKey:  cfg.ProxyCAKey,
	}, log)

	evidenceService, err := evidence.New(st, evidence.Config{
		Root:      cfg.EvidenceDir,
		MaxBytes:  cfg.EvidenceMaxBytes,
		Retention: time.Duration(cfg.EvidenceRetentionDays) * 24 * time.Hour,
	})
	if err != nil {
		egressServer.Close()
		egressRegistry.Close()
		st.Close()
		return nil, err
	}

	oastService, err := oast.New(st, oast.Config{
		Domain:   cfg.OASTDomain,
		AnswerIP: cfg.OASTAnswerIP,
		TTL:      time.Duration(cfg.OASTTTLHours) * time.Hour,
		Log:      log,
	})
	if err != nil {
		egressServer.Close()
		egressRegistry.Close()
		st.Close()
		return nil, err
	}

	// 收集器绑定失败只降级带外验证，不阻塞控制面启动；公网接入由配置显式开启。
	var oastDNS *oast.DNSCollector
	var oastHTTP *oast.HTTPCollector
	if cfg.OASTEnabled {
		oastDNS = oast.NewDNSCollector(oastService, cfg.OASTDNSAddr, log)
		if err := oastDNS.Start(); err != nil {
			log.Warn("OAST DNS 收集器启动失败，带外验证降级", zap.String("addr", cfg.OASTDNSAddr), zap.Error(err))
			oastDNS = nil
		}
		oastHTTP = oast.NewHTTPCollector(oastService, cfg.OASTHTTPAddr, log)
		if err := oastHTTP.Start(); err != nil {
			log.Warn("OAST HTTP 收集器启动失败，带外验证降级", zap.String("addr", cfg.OASTHTTPAddr), zap.Error(err))
			oastHTTP = nil
		}
	}

	verifyRegistry := verify.NewRegistry(
		verify.NewSQLiVerifier(egressRegistry),
		verify.NewXSSVerifier(egressRegistry),
		verify.NewSSRFVerifier(egressRegistry, oastService),
		verify.NewRCEVerifier(egressRegistry, oastService),
	)
	verifyService := verify.New(st, verifyRegistry, evidenceService)

	// SQLMap 外部安装才启用受控利用；缺失时模块不可用，不影响控制面。
	var modules []exploit.Module
	if strings.TrimSpace(cfg.SQLMapCLI) != "" {
		sqlmapConfig := exploit.SQLMapConfig{
			CLI: cfg.SQLMapCLI, Python: cfg.SQLMapPython, OutputRoot: cfg.SQLMapOutputDir,
		}
		if adapter, err := exploit.NewSQLMapAdapter(sqlmapConfig); err != nil {
			log.Warn("SQLMap S2 受控利用模块不可用", zap.String("cli", cfg.SQLMapCLI), zap.Error(err))
		} else {
			modules = append(modules, adapter)
		}
		if osAdapter, err := exploit.NewSQLMapOSAdapter(sqlmapConfig); err != nil {
			log.Warn("SQLMap S3 只读命令模块不可用", zap.String("cli", cfg.SQLMapCLI), zap.Error(err))
		} else {
			modules = append(modules, osAdapter)
		}
	}
	// 原生 DSL 不依赖外部二进制，但请求仍经授权出站策略。
	modules = append(modules, exploit.NewNativeModule(egressRegistry, offenseService, oastService))
	exploitService := exploit.New(st, evidenceService, egressRegistry, modules...)
	replayService := replay.New(st, offenseService, egressRegistry, evidenceService)

	// 实时事件源：数据库触发器 NOTIFY，经 SSE 下发，断线由前端轮询兜底。
	eventHub := events.NewHub()
	eventListener := events.NewListener(cfg.PostgreSQLDSN(), eventHub, log)
	eventListener.Start(ctx)

	// 闭环回放只打 shield 数据面；共享令牌由 serve 生成，缺失时回放保持不可用。
	loopService := loop.New(st)
	adminToken, tokenErr := shield.LoadAdminToken(cfg.ShieldAdminTokenFile)
	if tokenErr == nil {
		loopService.SetReplayTarget("http://"+cfg.ShieldHTTPAddr, adminToken)
	} else {
		log.Warn("闭环回放未配置，回放与晋级不可用", zap.Error(tokenErr))
	}

	application := &App{
		cfg:            cfg,
		log:            log,
		Scan:           scanService,
		Flow:           flowService,
		Report:         reporting.New(st, cfg.ReportRetention, log),
		Offense:        offenseService,
		Shield:         shield.New(st),
		Loop:           loopService,
		Egress:         egressRegistry,
		Verify:         verifyService,
		Approvals:      approval.New(st),
		Evidence:       evidenceService,
		Exploit:        exploitService,
		Replay:         replayService,
		OAST:           oastService,
		Events:         eventHub,
		store:          st,
		river:          client,
		flowRecorder:   flowRecorder,
		checker:        newHealthChecker(st, templateIndex, cfg.NucleiPath, cfg.KatanaPath),
		egressServer:   egressServer,
		oastDNS:        oastDNS,
		oastHTTP:       oastHTTP,
		eventsListener: eventListener,
	}
	application.Alerts = alerting.New(alerting.Config{
		Enabled:         cfg.AlertEnabled,
		Interval:        time.Duration(cfg.AlertIntervalSeconds) * time.Second,
		WebhookURL:      cfg.AlertWebhookURL,
		DeadManURL:      cfg.AlertDeadManURL,
		ShieldRequired:  cfg.AlertShieldRequired,
		QueueBacklog:    cfg.AlertQueueBacklog,
		EvidenceQuota:   cfg.AlertEvidenceQuota,
		EmptyAcquireMax: 50,
	}, func(ctx context.Context) (alerting.Snapshot, error) {
		return application.alertSnapshot(ctx, cfg, adminToken)
	}, log)
	return application, nil
}

// Start 启动 River 队列消费与告警评估。
func (a *App) Start(ctx context.Context) error {
	if a.Alerts != nil {
		a.Alerts.Start(ctx)
	}
	return a.river.Start(ctx)
}

// Shutdown 停止队列、流量写入与存储连接。
func (a *App) Shutdown(ctx context.Context) {
	stopCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := a.river.Stop(stopCtx); err != nil {
		a.log.Warn("停止 River 客户端失败", zap.Error(err))
	}
	if a.egressServer != nil {
		a.egressServer.Close()
	}
	if a.Egress != nil {
		a.Egress.Close()
	}
	a.flowRecorder.Stop(stopCtx)
	if a.oastHTTP != nil {
		if err := a.oastHTTP.Close(stopCtx); err != nil {
			a.log.Warn("停止 OAST HTTP 收集器失败", zap.Error(err))
		}
	}
	if a.oastDNS != nil {
		a.oastDNS.Close()
	}
	if a.eventsListener != nil {
		a.eventsListener.Close()
	}
	a.store.Close()
}

// RecordProxyFlow 接收被动代理完成的流量并交由异步队列落库。
func (a *App) RecordProxyFlow(flow *models.ProxyFlow) {
	a.flowRecorder.Enqueue(flow)
}

// ListShieldEvents 游标查询防护事件，供控制面 API 使用。
func (a *App) ListShieldEvents(ctx context.Context, siteID, action string, before time.Time, beforeID string, limit int) ([]*models.ShieldEvent, error) {
	return a.store.ListShieldEvents(ctx, store.ShieldEventFilter{
		SiteID: siteID, Action: action, Before: before, BeforeID: beforeID, Limit: limit,
	})
}

// ConfigInfo 返回可对外展示的运行配置，不包含数据库口令等敏感项。
func (a *App) ConfigInfo() map[string]interface{} {
	return map[string]interface{}{
		"version":                a.cfg.Version,
		"log_level":              a.cfg.LogLevel,
		"bind_host":              a.cfg.BindHost,
		"api_port":               a.cfg.APIPort,
		"proxy_port":             a.cfg.ProxyPort,
		"egress_port":            a.cfg.EgressPort,
		"concurrency":            a.cfg.Concurrency,
		"max_tasks":              a.cfg.MaxTasks,
		"retry_times":            a.cfg.RetryTimes,
		"max_depth":              a.cfg.MaxDepth,
		"timeout":                a.cfg.Timeout,
		"max_pages":              a.cfg.MaxPages,
		"rate_limit":             a.cfg.RateLimit,
		"nuclei_rate_limit":      a.cfg.NucleiRateLimit,
		"nuclei_concurrency":     a.cfg.NucleiConcurrency,
		"report_retention":       a.cfg.ReportRetention,
		"templates_dir":          a.cfg.TemplatesDir,
		"official_templates_dir": a.cfg.OfficialTemplatesDir,
		"dashboard_port":         a.cfg.DashboardPort,
		"evidence_dir":           a.cfg.EvidenceDir,
		"evidence_max_bytes":     a.cfg.EvidenceMaxBytes,
		"oast_enabled":           a.cfg.OASTEnabled,
		"oast_domain":            a.cfg.OASTDomain,
		"oast_dns_addr":          a.cfg.OASTDNSAddr,
		"oast_http_addr":         a.cfg.OASTHTTPAddr,
		"shield_http_addr":       a.cfg.ShieldHTTPAddr,
		"shield_admin_addr":      a.cfg.ShieldAdminAddr,
		"shield_reload_seconds":  a.cfg.ShieldReloadSeconds,
		"sqlmap_configured":      strings.TrimSpace(a.cfg.SQLMapCLI) != "",
	}
}
