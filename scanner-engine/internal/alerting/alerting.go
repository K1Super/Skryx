// Package alerting 周期评估控制面与数据面健康，并在状态变化时通知。
// 告警规则内置、阈值可配；通知支持 webhook，未配置时只写结构化日志。
package alerting

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

// Snapshot 是一次评估的输入。
type Snapshot struct {
	RunningTasks     int
	Findings         int
	EvidenceBytes    int64
	OASTInteractions int
	QueueBacklog     int
	PoolEmptyAcquire int64
	ShieldReachable  bool
	ShieldDropped    int64
	ShieldLastError  string
}

// Config 是告警器配置。
type Config struct {
	Enabled         bool
	Interval        time.Duration
	WebhookURL      string
	DeadManURL      string
	ShieldRequired  bool
	QueueBacklog    int
	EvidenceQuota   int64
	EmptyAcquireMax int64
}

// Alert 是一条告警或恢复通知。
type Alert struct {
	Rule       string                 `json:"rule"`
	Status     string                 `json:"status"`
	Summary    string                 `json:"summary"`
	Details    map[string]interface{} `json:"details,omitempty"`
	OccurredAt time.Time              `json:"occurred_at"`
}

// Status 是告警器对外状态。
type Status struct {
	Enabled               bool      `json:"enabled"`
	LastCheck             time.Time `json:"last_check,omitempty"`
	LastError             string    `json:"last_error,omitempty"`
	Firing                []Alert   `json:"firing"`
	ShieldReachable       bool      `json:"shield_reachable"`
	DeadMan               bool      `json:"dead_man"`
	QueueBacklogThreshold int       `json:"queue_backlog_threshold"`
	EvidenceQuotaBytes    int64     `json:"evidence_quota_bytes"`
}

// Provider 采集当前快照。
type Provider func(ctx context.Context) (Snapshot, error)

// Runner 周期评估告警规则。
type Runner struct {
	cfg      Config
	provider Provider
	log      *zap.Logger
	client   *http.Client

	mu               sync.Mutex
	firing           map[string]Alert
	everReachable    bool
	lastCheck        time.Time
	lastError        string
	lastDropped      int64
	lastEmptyAcquire int64
	shieldReachable  bool
}

// New 创建告警器。
func New(cfg Config, provider Provider, log *zap.Logger) *Runner {
	return &Runner{
		cfg:      cfg,
		provider: provider,
		log:      log,
		client:   &http.Client{Timeout: 5 * time.Second},
		firing:   map[string]Alert{},
	}
}

// Start 启动周期评估；未启用时直接返回。
func (r *Runner) Start(ctx context.Context) {
	if r == nil || !r.cfg.Enabled {
		return
	}
	interval := r.cfg.Interval
	if interval < 5*time.Second {
		interval = 30 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		r.Evaluate(ctx)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				r.Evaluate(ctx)
			}
		}
	}()
}

// Evaluate 执行一次评估；状态变化时发送通知并更新 dead-man 心跳。
func (r *Runner) Evaluate(ctx context.Context) {
	if r == nil || r.provider == nil {
		return
	}
	snapshot, err := r.provider(ctx)
	if err != nil {
		r.mu.Lock()
		r.lastCheck = time.Now()
		r.lastError = err.Error()
		r.mu.Unlock()
		r.log.Warn("采集告警指标失败", zap.Error(err))
		return
	}
	now := time.Now()
	triggers := map[string]map[string]interface{}{}
	eventAlerts := make([]Alert, 0, 2)
	r.mu.Lock()
	r.lastCheck = now
	r.lastError = ""
	r.shieldReachable = snapshot.ShieldReachable
	if snapshot.ShieldReachable {
		r.everReachable = true
	}
	if (r.cfg.ShieldRequired || r.everReachable) && !snapshot.ShieldReachable {
		triggers["shield_unavailable"] = map[string]interface{}{"reachable": false}
	}
	// 事件型告警只通知一次，不保持 firing，避免持续丢弃时刷屏。
	if snapshot.ShieldDropped > r.lastDropped {
		eventAlerts = append(eventAlerts, Alert{
			Rule: "shield_event_dropped", Status: "firing", Summary: summaryFor("shield_event_dropped"),
			Details: map[string]interface{}{
				"dropped_total": snapshot.ShieldDropped,
				"delta":         snapshot.ShieldDropped - r.lastDropped,
			},
			OccurredAt: now,
		})
	}
	r.lastDropped = snapshot.ShieldDropped
	if strings.TrimSpace(snapshot.ShieldLastError) != "" {
		triggers["shield_reload_failed"] = map[string]interface{}{"last_error": snapshot.ShieldLastError}
	}
	if r.cfg.QueueBacklog > 0 && snapshot.QueueBacklog >= r.cfg.QueueBacklog {
		triggers["queue_backlog"] = map[string]interface{}{
			"backlog": snapshot.QueueBacklog, "threshold": r.cfg.QueueBacklog,
		}
	}
	if snapshot.PoolEmptyAcquire > r.lastEmptyAcquire &&
		snapshot.PoolEmptyAcquire-r.lastEmptyAcquire >= r.cfg.EmptyAcquireMax && r.cfg.EmptyAcquireMax > 0 {
		eventAlerts = append(eventAlerts, Alert{
			Rule: "db_pool_exhausted", Status: "firing", Summary: summaryFor("db_pool_exhausted"),
			Details: map[string]interface{}{
				"empty_acquire_delta": snapshot.PoolEmptyAcquire - r.lastEmptyAcquire,
			},
			OccurredAt: now,
		})
	}
	r.lastEmptyAcquire = snapshot.PoolEmptyAcquire
	if r.cfg.EvidenceQuota > 0 && snapshot.EvidenceBytes >= r.cfg.EvidenceQuota {
		triggers["evidence_quota"] = map[string]interface{}{
			"evidence_bytes": snapshot.EvidenceBytes, "quota_bytes": r.cfg.EvidenceQuota,
		}
	}

	newAlerts := make([]Alert, 0, len(triggers))
	resolved := make([]Alert, 0, len(r.firing))
	for rule := range r.firing {
		if _, ok := triggers[rule]; !ok {
			alert := r.firing[rule]
			alert.Status = "resolved"
			alert.OccurredAt = now
			resolved = append(resolved, alert)
			delete(r.firing, rule)
		}
	}
	for rule, details := range triggers {
		if _, ok := r.firing[rule]; ok {
			continue
		}
		alert := Alert{
			Rule: rule, Status: "firing", Summary: summaryFor(rule),
			Details: details, OccurredAt: now,
		}
		r.firing[rule] = alert
		newAlerts = append(newAlerts, alert)
	}
	firingCount := len(r.firing)
	r.mu.Unlock()

	for _, alert := range newAlerts {
		r.notify(ctx, alert)
	}
	for _, alert := range eventAlerts {
		r.notify(ctx, alert)
	}
	for _, alert := range resolved {
		r.notify(ctx, alert)
	}
	r.heartbeat(ctx, firingCount)
}

// Status 返回当前告警状态。
func (r *Runner) Status() Status {
	if r == nil {
		return Status{Firing: []Alert{}}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	items := make([]Alert, 0, len(r.firing))
	for _, alert := range r.firing {
		items = append(items, alert)
	}
	sort.Slice(items, func(left, right int) bool { return items[left].Rule < items[right].Rule })
	return Status{
		Enabled:               r.cfg.Enabled,
		LastCheck:             r.lastCheck,
		LastError:             r.lastError,
		Firing:                items,
		ShieldReachable:       r.shieldReachable,
		DeadMan:               strings.TrimSpace(r.cfg.DeadManURL) != "",
		QueueBacklogThreshold: r.cfg.QueueBacklog,
		EvidenceQuotaBytes:    r.cfg.EvidenceQuota,
	}
}

func (r *Runner) notify(ctx context.Context, alert Alert) {
	if alert.Status == "firing" {
		r.log.Warn("触发告警",
			zap.String("rule", alert.Rule),
			zap.String("summary", alert.Summary),
			zap.Any("details", alert.Details))
	} else {
		r.log.Info("告警恢复", zap.String("rule", alert.Rule))
	}
	if strings.TrimSpace(r.cfg.WebhookURL) == "" {
		return
	}
	if err := r.post(ctx, r.cfg.WebhookURL, alert); err != nil {
		r.log.Warn("发送告警 webhook 失败", zap.String("rule", alert.Rule), zap.Error(err))
	}
}

func (r *Runner) heartbeat(ctx context.Context, firing int) {
	if strings.TrimSpace(r.cfg.DeadManURL) == "" {
		return
	}
	payload := map[string]interface{}{
		"component":     "skryx-control-plane",
		"timestamp":     time.Now().UTC(),
		"alerts_firing": firing,
	}
	if err := r.post(ctx, r.cfg.DeadManURL, payload); err != nil {
		r.log.Warn("dead-man 心跳失败", zap.Error(err))
	}
}

func (r *Runner) post(ctx context.Context, url string, payload interface{}) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json; charset=utf-8")
	request.Header.Set("User-Agent", "Skryx-Alerting/1.0")
	response, err := r.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode >= 300 {
		return fmt.Errorf("webhook 返回状态码 %d", response.StatusCode)
	}
	return nil
}

func summaryFor(rule string) string {
	switch rule {
	case "shield_unavailable":
		return "防护数据面不可达"
	case "shield_event_dropped":
		return "防护事件发生丢弃，命中事件可能缺失"
	case "shield_reload_failed":
		return "防护规则重载失败，数据面可能仍在使用旧配置"
	case "queue_backlog":
		return "扫描队列积压超过阈值"
	case "db_pool_exhausted":
		return "数据库连接池出现等待"
	case "evidence_quota":
		return "证据存储达到配额阈值"
	default:
		return rule
	}
}
