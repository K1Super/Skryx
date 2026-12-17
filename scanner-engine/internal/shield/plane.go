package shield

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	"go.uber.org/zap"

	"skryx/scanner/models"
)

// RouteStore 提供数据面路由快照。
type RouteStore interface {
	ListShieldRoutes(ctx context.Context) ([]*models.ShieldRoute, error)
}

// Plane 组合反向代理、事件写入与配置热加载。
type Plane struct {
	Store   RouteStore
	Proxy   *Proxy
	Events  *EventWriter
	Metrics *Metrics
	TLS     *TLSEngine

	log *zap.Logger

	mu          sync.RWMutex
	lastReload  time.Time
	lastError   string
	startedAt   time.Time
	ruleVersion string
	ruleCount   int
}

func NewPlane(store RouteStore, eventStore EventStore, log *zap.Logger) *Plane {
	events := NewEventWriter(eventStore, log)
	metrics := NewMetrics()
	proxy := NewProxy(events, log)
	proxy.SetMetrics(metrics)
	return &Plane{
		Store:     store,
		Proxy:     proxy,
		Events:    events,
		Metrics:   metrics,
		log:       log,
		startedAt: time.Now(),
	}
}

// Start 启动事件写入并周期性重载路由；数据库不可用时保留旧路由继续服务。
func (p *Plane) Start(ctx context.Context, interval time.Duration) {
	p.Events.Start(ctx)
	if interval <= 0 {
		interval = 5 * time.Second
	}
	if _, err := p.Reload(ctx); err != nil {
		p.log.Warn("首次加载防护路由失败，保持空路由", zap.Error(err))
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := p.Reload(ctx); err != nil {
					p.log.Warn("重载防护路由失败，保留旧路由", zap.Error(err))
				}
			}
		}
	}()
}

// Reload 从数据库加载路由并原子替换。
func (p *Plane) Reload(ctx context.Context) (int, error) {
	routes, err := p.Store.ListShieldRoutes(ctx)
	p.mu.Lock()
	p.lastReload = time.Now()
	if err != nil {
		p.lastError = err.Error()
		p.mu.Unlock()
		return 0, err
	}
	p.lastError = ""
	p.mu.Unlock()

	count := p.Proxy.SetRoutes(routes)
	// 热加载时同步刷新静态证书缓存，新增证书无需重启数据面。
	if p.TLS != nil {
		p.TLS.Refresh()
	}
	return count, nil
}

// Close 刷出事件并关闭上游空闲连接。
func (p *Plane) Close(ctx context.Context) {
	p.Events.Close(ctx)
	p.Proxy.Close()
}

// RuleVersionStore 记录 CRS 规则输入版本。
type RuleVersionStore interface {
	RecordShieldRuleVersion(ctx context.Context, version, sha256Hex string, ruleCount int) error
}

// RecordRuleVersion 计算并落库当前 CRS 规则版本。
func (p *Plane) RecordRuleVersion(ctx context.Context) error {
	store, ok := p.Store.(RuleVersionStore)
	if !ok {
		return nil
	}
	version, sha, count, err := CRSRuleInfo()
	if err != nil {
		return err
	}
	if err := store.RecordShieldRuleVersion(ctx, version, sha, count); err != nil {
		return err
	}
	p.mu.Lock()
	p.ruleVersion = version
	p.ruleCount = count
	p.mu.Unlock()
	return nil
}

// Status 返回数据面运行状态，供本地管理口展示。
type Status struct {
	Version     string    `json:"version"`
	Uptime      string    `json:"uptime"`
	Routes      int       `json:"routes"`
	LastReload  time.Time `json:"last_reload,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	Dropped     int64     `json:"dropped_events"`
	Inserted    int64     `json:"inserted_events"`
	EventsQueue int       `json:"events_queue"`
	RuleVersion string    `json:"rule_version,omitempty"`
	RuleCount   int       `json:"rule_count"`
	TLSActive   bool      `json:"tls_active"`
	StaticCerts int       `json:"static_certs"`
	ACMEEnabled bool      `json:"acme_enabled"`
}

func (p *Plane) Status(version string) Status {
	p.mu.RLock()
	lastReload, lastError := p.lastReload, p.lastError
	ruleVersion, ruleCount := p.ruleVersion, p.ruleCount
	p.mu.RUnlock()
	status := Status{
		Version:     version,
		Uptime:      time.Since(p.startedAt).Round(time.Second).String(),
		Routes:      p.Proxy.RouteCount(),
		LastReload:  lastReload,
		LastError:   lastError,
		Dropped:     p.Events.Dropped(),
		Inserted:    p.Events.Inserted(),
		EventsQueue: len(p.Events.queue),
		RuleVersion: ruleVersion,
		RuleCount:   ruleCount,
	}
	if p.TLS != nil {
		status.TLSActive = p.TLS.Active()
		status.StaticCerts = p.TLS.StaticCount()
		status.ACMEEnabled = p.TLS.ACMEEnabled()
	}
	return status
}

// WriteMetrics 输出 Prometheus 文本格式指标：计数由 Proxy 维护，动态量在抓取时计算。
func (p *Plane) WriteMetrics(w io.Writer) {
	status := p.Status("")
	pass, hit, insert := p.Events.DroppedByKind()

	fmt.Fprintf(w, "# HELP skryx_shield_routes 当前生效的域名路由数量\n")
	fmt.Fprintf(w, "# TYPE skryx_shield_routes gauge\n")
	fmt.Fprintf(w, "skryx_shield_routes %d\n", status.Routes)

	fmt.Fprintf(w, "# HELP skryx_shield_tls_active 数据面 TLS 是否已就绪\n")
	fmt.Fprintf(w, "# TYPE skryx_shield_tls_active gauge\n")
	fmt.Fprintf(w, "skryx_shield_tls_active %s\n", gaugeValue(status.TLSActive))

	fmt.Fprintf(w, "# HELP skryx_shield_static_certs 已加载的静态证书数量\n")
	fmt.Fprintf(w, "# TYPE skryx_shield_static_certs gauge\n")
	fmt.Fprintf(w, "skryx_shield_static_certs %d\n", status.StaticCerts)

	fmt.Fprintf(w, "# HELP skryx_shield_rules_loaded 已加载的 CRS 规则数量\n")
	fmt.Fprintf(w, "# TYPE skryx_shield_rules_loaded gauge\n")
	fmt.Fprintf(w, "skryx_shield_rules_loaded %d\n", status.RuleCount)

	fmt.Fprintf(w, "# HELP skryx_shield_event_queue_depth 事件写队列深度\n")
	fmt.Fprintf(w, "# TYPE skryx_shield_event_queue_depth gauge\n")
	fmt.Fprintf(w, "skryx_shield_event_queue_depth %d\n", status.EventsQueue)

	fmt.Fprintf(w, "# HELP skryx_shield_events_dropped_total 按 kind 统计的事件丢弃数\n")
	fmt.Fprintf(w, "# TYPE skryx_shield_events_dropped_total counter\n")
	fmt.Fprintf(w, "skryx_shield_events_dropped_total{kind=\"pass_sample\"} %d\n", pass)
	fmt.Fprintf(w, "skryx_shield_events_dropped_total{kind=\"hit\"} %d\n", hit)
	fmt.Fprintf(w, "skryx_shield_events_dropped_total{kind=\"insert\"} %d\n", insert)

	fmt.Fprintf(w, "# HELP skryx_shield_degraded 数据面是否处于降级状态\n")
	fmt.Fprintf(w, "# TYPE skryx_shield_degraded gauge\n")
	fmt.Fprintf(w, "skryx_shield_degraded %s\n", gaugeValue(status.LastError != "" || status.Dropped > 0 ||
		status.EventsQueue >= eventQueueSize*9/10))

	p.Metrics.Write(w)
}

func gaugeValue(active bool) string {
	if active {
		return "1"
	}
	return "0"
}
