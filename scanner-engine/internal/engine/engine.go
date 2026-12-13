package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"go.uber.org/zap"

	"skryx/scanner/internal/config"
	"skryx/scanner/internal/crawler"
	"skryx/scanner/internal/flows"
	"skryx/scanner/internal/health"
	"skryx/scanner/internal/httpclient"
	"skryx/scanner/internal/nuclei"
	"skryx/scanner/internal/store"
	tplindex "skryx/scanner/internal/templates"
	"skryx/scanner/models"
)

const scanQueue = "scan"

// Engine 扫描引擎：Postgres 持久化 + River 任务队列 + katana/nuclei 执行。
type Engine struct {
	cfg           *config.Config
	log           *zap.Logger
	store         *store.Store
	river         *river.Client[pgx.Tx]
	templateIndex *tplindex.Index
	nuclei        *nuclei.Runner
	flowRecorder  *flows.Recorder
	health        *health.Checker

	startTime time.Time
}

func New(ctx context.Context, cfg *config.Config, log *zap.Logger) (*Engine, error) {
	st, err := store.New(ctx, cfg.PostgreSQLDSN())
	if err != nil {
		return nil, err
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

	crawl := crawler.New(cfg.KatanaPath, cfg.UserAgent, cfg.Timeout, log)
	runner := nuclei.NewRunner(cfg.NucleiPath, cfg.NucleiRateLimit, cfg.NucleiConcurrency, cfg.Timeout, log)

	worker := &ScanWorker{
		store:         st,
		http:          httpclient.New(cfg),
		crawler:       crawl,
		nuclei:        runner,
		templateIndex: templateIndex,
		maxPages:      cfg.MaxPages,
		defaultRate:   cfg.RateLimit,
		log:           log,
	}

	workers := river.NewWorkers()
	river.AddWorker(workers, worker)

	client, err := river.NewClient(driver, &river.Config{
		Queues: map[string]river.QueueConfig{
			scanQueue: {MaxWorkers: 2},
		},
		Workers:         workers,
		JobTimeout:      30 * time.Minute,
		SoftStopTimeout: 2 * time.Minute,
	})
	if err != nil {
		st.Close()
		return nil, fmt.Errorf("初始化 River 客户端失败: %w", err)
	}

	flowRecorder := flows.NewRecorder(st, log)
	flowRecorder.Start()

	return &Engine{
		cfg:           cfg,
		log:           log,
		store:         st,
		river:         client,
		templateIndex: templateIndex,
		nuclei:        runner,
		flowRecorder:  flowRecorder,
		health:        newHealthChecker(st, templateIndex, cfg.NucleiPath, cfg.KatanaPath),
		startTime:     time.Now(),
	}, nil
}

func (e *Engine) Start(ctx context.Context) error {
	return e.river.Start(ctx)
}

func (e *Engine) Shutdown(ctx context.Context) {
	stopCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := e.river.Stop(stopCtx); err != nil {
		e.log.Warn("停止 River 客户端失败", zap.Error(err))
	}
	e.flowRecorder.Stop(stopCtx)
	e.store.Close()
}

// RecordProxyFlow 接收被动代理完成的流量并交由异步队列落库。
func (e *Engine) RecordProxyFlow(flow *models.ProxyFlow) {
	e.flowRecorder.Enqueue(flow)
}

// ScanArgs River 扫描任务参数。
// TemplateFiles 非空时只扫描指定模板；否则扫描 TemplateDir 整集并应用 Tags/Severities 过滤。
type ScanArgs struct {
	TaskID        string            `json:"task_id"`
	Targets       []string          `json:"targets"`
	MaxDepth      int               `json:"max_depth"`
	Timeout       int               `json:"timeout"`
	MaxPages      int               `json:"max_pages"`
	Concurrency   int               `json:"concurrency"`
	Scope         []string          `json:"scope"`
	ExcludePaths  []string          `json:"exclude_paths"`
	Tags          []string          `json:"tags"`
	Severities    []string          `json:"severities"`
	TemplateDir   string            `json:"template_dir"`
	TemplateFiles []string          `json:"template_files"`
	Headers       map[string]string `json:"headers"`
}

func (ScanArgs) Kind() string { return "scan" }

// ScanWorker 执行扫描流水线：katana URL 发现 -> nuclei 模板检测 -> 结果入库。
type ScanWorker struct {
	river.WorkerDefaults[ScanArgs]

	store         *store.Store
	http          *httpclient.Client
	crawler       *crawler.Crawler
	nuclei        *nuclei.Runner
	templateIndex *tplindex.Index
	maxPages      int
	defaultRate   int
	log           *zap.Logger
}

func (w *ScanWorker) Timeout(*river.Job[ScanArgs]) time.Duration {
	return 30 * time.Minute
}

func (w *ScanWorker) Work(ctx context.Context, job *river.Job[ScanArgs]) error {
	args := job.Args
	started := time.Now()
	marked, markErr := w.store.MarkRunning(ctx, args.TaskID)
	if markErr != nil {
		w.log.Error("更新任务状态失败", zap.String("task", args.TaskID), zap.Error(markErr))
	} else if !marked && taskStopped(ctx, w.store, args.TaskID) {
		return w.finishStopped(ctx, args.TaskID, 0, 0, 0)
	}

	totalURLs := 0
	scannedURLs := 0
	vulnCount := 0
	seen := make(map[string]struct{})

	// persistResults 将本轮结果去重后立即落库，保证任务被终止时已发现的结果不丢失。
	persistResults := func(results []nuclei.Result) error {
		fresh := make([]*models.Vulnerability, 0, len(results))
		for _, result := range results {
			key := result.Name + "|" + result.MatchedAt
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			fresh = append(fresh, w.toVulnerability(args.TaskID, result))
		}
		if len(fresh) == 0 {
			return nil
		}
		if err := w.store.InsertResults(context.WithoutCancel(ctx), fresh); err != nil {
			return err
		}
		vulnCount += len(fresh)
		return nil
	}

	for _, target := range args.Targets {
		if ctx.Err() != nil {
			return w.finishStopped(ctx, args.TaskID, totalURLs, scannedURLs, vulnCount)
		}

		info := w.probeTarget(ctx, target)
		if info != nil {
			_ = w.store.SaveTargetInfo(ctx, args.TaskID, info)
		}

		depth := args.MaxDepth
		if depth < 1 {
			depth = 1
		}
		maxPages := args.MaxPages
		if maxPages < 1 {
			maxPages = w.maxPages
		}

		urls, err := w.crawler.Start(ctx, target, depth, maxPages, args.Timeout, args.Concurrency, args.Headers)
		if err != nil {
			if ctx.Err() != nil {
				return w.finishStopped(ctx, args.TaskID, totalURLs, scannedURLs, vulnCount)
			}
			w.log.Warn("katana 爬取失败，直接对目标执行模板检测", zap.String("target", target), zap.Error(err))
		}
		scanURLs := filterScanURLs(target, urls, args.Scope, args.ExcludePaths)
		totalURLs += len(scanURLs)

		results, runErr := w.nuclei.Run(ctx, scanURLs, nuclei.RunOptions{
			TemplatesDir:  args.TemplateDir,
			TemplateFiles: args.TemplateFiles,
			Tags:          args.Tags,
			Severities:    args.Severities,
			Concurrency:   args.Concurrency,
			Timeout:       args.Timeout,
			Headers:       args.Headers,
		})
		if persistErr := persistResults(results); persistErr != nil {
			w.finishFailed(ctx, args.TaskID, persistErr, totalURLs, scannedURLs, vulnCount)
			return persistErr
		}

		if runErr != nil {
			if ctx.Err() != nil || taskStopped(ctx, w.store, args.TaskID) {
				return w.finishStopped(ctx, args.TaskID, totalURLs, scannedURLs, vulnCount)
			}
			w.finishFailed(ctx, args.TaskID, runErr, totalURLs, scannedURLs, vulnCount)
			return runErr
		}

		scannedURLs += len(scanURLs)
		_ = w.store.UpdateProgress(context.WithoutCancel(ctx), args.TaskID, totalURLs, scannedURLs, vulnCount)
	}

	if taskStopped(ctx, w.store, args.TaskID) {
		return w.finishStopped(ctx, args.TaskID, totalURLs, scannedURLs, vulnCount)
	}

	if err := w.store.FinishTask(context.WithoutCancel(ctx), args.TaskID, "completed", "", totalURLs, scannedURLs, vulnCount); err != nil {
		return err
	}

	w.log.Info("扫描任务完成",
		zap.String("task", args.TaskID),
		zap.Int("urls", totalURLs),
		zap.Int("vulns", vulnCount),
		zap.Duration("duration", time.Since(started)),
	)
	return nil
}

func taskStopped(ctx context.Context, store *store.Store, taskID string) bool {
	task, err := store.GetTask(context.WithoutCancel(ctx), taskID)
	return err == nil && task.Status == "stopped"
}

func (w *ScanWorker) probeTarget(ctx context.Context, target string) *models.TargetInfo {
	info := &models.TargetInfo{URL: target, Time: time.Now()}
	resp, err := w.http.Do(ctx, "GET", target, nil, nil)
	if err != nil {
		w.log.Debug("目标信息收集失败", zap.String("target", target), zap.Error(err))
		return info
	}
	info.StatusCode = resp.StatusCode
	info.ServerType = resp.Header.Get("Server")
	return info
}

func (w *ScanWorker) toVulnerability(taskID string, result nuclei.Result) *models.Vulnerability {
	category := ""
	method := result.Method
	if method == "" {
		method = "GET"
	}
	if info, ok := w.templateIndex.LookupByID(result.TemplateID); ok {
		category = info.Category
	}

	evidence := strings.Join(result.Extracted, ", ")
	if evidence == "" {
		evidence = truncate(result.Raw, 500)
	}

	// 置信度来自真实匹配证据：模板提取到结果或声明匹配器时为高，否则为中等。
	confidence := "medium"
	if len(result.Extracted) > 0 || result.MatcherName != "" {
		confidence = "high"
	}

	return &models.Vulnerability{
		ID:          uuid.NewString(),
		TaskID:      taskID,
		Type:        result.Name,
		Category:    category,
		Severity:    result.Severity,
		URL:         result.MatchedAt,
		Method:      method,
		Evidence:    evidence,
		Description: result.Description,
		Solution:    result.Remediation,
		Reference:   result.Reference,
		CVSS:        result.CVSS,
		CWE:         result.CWE,
		Confidence:  confidence,
		Status:      "unverified",
		FoundAt:     time.Now(),
		Tags:        result.Tags,
	}
}

func (w *ScanWorker) finishStopped(ctx context.Context, taskID string, totalURLs, scannedURLs, vulnCount int) error {
	_ = w.store.FinishTask(context.WithoutCancel(ctx), taskID, "stopped", "", totalURLs, scannedURLs, vulnCount)
	w.log.Info("扫描任务已停止", zap.String("task", taskID))
	return nil
}

func (w *ScanWorker) finishFailed(ctx context.Context, taskID string, err error, totalURLs, scannedURLs, vulnCount int) {
	_ = w.store.FinishTask(context.WithoutCancel(ctx), taskID, "failed", err.Error(), totalURLs, scannedURLs, vulnCount)
	w.log.Error("扫描任务失败", zap.String("task", taskID), zap.Error(err))
}

// StartScan 创建任务并投递 River 队列。
func (e *Engine) StartScan(ctx context.Context, req map[string]interface{}) (map[string]interface{}, error) {
	parsed, err := e.parseScanRequest(req)
	if err != nil {
		return nil, err
	}

	task := &models.ScanTask{
		ID:           uuid.NewString(),
		Name:         parsed.name,
		Target:       parsed.targetRaw,
		TargetType:   parsed.targetType,
		Status:       "pending",
		Scope:        parsed.scope,
		ExcludePaths: parsed.excludePaths,
		Concurrency:  parsed.concurrency,
		MaxDepth:     parsed.maxDepth,
		Timeout:      parsed.timeout,
		TemplateSet:  parsed.templateSet,
		TemplateKeys: parsed.templateKeys,
		Tags:         parsed.tags,
		Severities:   parsed.severities,
		CreatedAt:    time.Now(),
	}
	if err := e.store.CreateTask(ctx, task); err != nil {
		return nil, fmt.Errorf("创建扫描任务失败: %w", err)
	}

	args := ScanArgs{
		TaskID:        task.ID,
		Targets:       parsed.targets,
		MaxDepth:      parsed.maxDepth,
		Timeout:       parsed.timeout,
		MaxPages:      e.cfg.MaxPages,
		Concurrency:   parsed.concurrency,
		Scope:         parsed.scope,
		ExcludePaths:  parsed.excludePaths,
		Tags:          parsed.tags,
		Severities:    parsed.severities,
		TemplateDir:   parsed.templateDir,
		TemplateFiles: parsed.templateFiles,
		Headers:       parsed.headers,
	}

	inserted, err := e.river.Insert(ctx, args, &river.InsertOpts{
		Queue:       scanQueue,
		MaxAttempts: 1,
	})
	if err != nil {
		_ = e.store.FinishTask(ctx, task.ID, "failed", err.Error(), 0, 0, 0)
		return nil, fmt.Errorf("投递扫描任务失败: %w", err)
	}
	if inserted != nil && inserted.Job != nil {
		_ = e.store.SetJobID(ctx, task.ID, inserted.Job.ID)
	}

	e.log.Info("扫描任务已创建",
		zap.String("task", task.ID),
		zap.String("target", parsed.targetRaw),
		zap.Int("targets", len(parsed.targets)),
		zap.Int("template_files", len(parsed.templateFiles)),
		zap.String("template_dir", parsed.templateDir),
		zap.Strings("tags", parsed.tags),
		zap.Strings("severities", parsed.severities),
		zap.Int("concurrency", parsed.concurrency),
		zap.Strings("scope", parsed.scope),
		zap.Strings("exclude_paths", parsed.excludePaths),
	)
	return map[string]interface{}{"taskId": task.ID, "status": "queued"}, nil
}

// SearchTemplates 查询模板中心索引。
func (e *Engine) SearchTemplates(query tplindex.Query) tplindex.Result {
	return e.templateIndex.Search(query)
}

// StopScan 取消当前活动任务。
func (e *Engine) StopScan(ctx context.Context) error {
	task, err := e.store.LatestActiveTask(ctx)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	return e.StopTask(ctx, task.ID)
}

// StopTask 终止指定任务。
func (e *Engine) StopTask(ctx context.Context, taskID string) error {
	task, err := e.store.GetTask(ctx, taskID)
	if err != nil {
		return err
	}
	if task.Status != "pending" && task.Status != "running" {
		return errors.New("任务已结束，无法终止")
	}
	// 先落库状态，确保 worker 收尾时不会把 stopped 覆盖为 completed。
	if err := e.store.SetStatus(ctx, taskID, "stopped"); err != nil {
		return err
	}
	if task.JobID > 0 {
		if _, err := e.river.JobCancel(ctx, task.JobID); err != nil {
			e.log.Warn("取消 River 任务失败", zap.Int64("job", task.JobID), zap.Error(err))
		}
	}
	return nil
}

// ListTasks 分页查询任务历史，status 支持具体状态或 active。
func (e *Engine) ListTasks(ctx context.Context, status string, page, pageSize int) (map[string]interface{}, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}

	tasks, total, err := e.store.ListTasks(ctx, status, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, err
	}
	if tasks == nil {
		tasks = []*models.ScanTask{}
	}
	return map[string]interface{}{
		"data":     tasks,
		"total":    total,
		"page":     page,
		"pageSize": pageSize,
	}, nil
}

// GetTask 查询任务详情。
func (e *Engine) GetTask(ctx context.Context, taskID string) (map[string]interface{}, error) {
	task, err := e.store.GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{"data": task}, nil
}

// GetStatus 返回与 Dashboard 兼容的状态结构；数据库故障向上返回，避免伪装为空闲。
func (e *Engine) GetStatus(ctx context.Context) (map[string]interface{}, error) {
	status := "idle"
	vulnCount := 0
	var currentTask interface{}

	task, err := e.store.LatestTask(ctx)
	if err == nil && task != nil {
		status = task.Status
		currentTask = map[string]interface{}{
			"id":         task.ID,
			"task_no":    task.TaskNo,
			"target":     task.Target,
			"name":       task.Name,
			"started_at": task.StartedAt,
		}
		if task.Statistics != nil {
			vulnCount = task.Statistics.VulnCount
		}
	} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		e.log.Warn("读取任务状态失败", zap.Error(err))
		return nil, err
	}

	stats := map[string]interface{}{
		"TotalURLs":    0,
		"ScannedURLs":  0,
		"VulnFound":    vulnCount,
		"ScanDuration": int64(0),
	}
	if task != nil && task.Statistics != nil {
		stats["TotalURLs"] = task.Statistics.TotalURLs
		stats["ScannedURLs"] = task.Statistics.ScannedURLs
		if !task.StartedAt.IsZero() {
			end := task.CompletedAt
			if end.IsZero() {
				end = time.Now()
			}
			stats["ScanDuration"] = end.Sub(task.StartedAt).Nanoseconds()
		}
	}

	return map[string]interface{}{
		"status":      status,
		"currentTask": currentTask,
		"stats":       stats,
		"vulnCount":   vulnCount,
		"uptime":      time.Since(e.startTime).String(),
	}, nil
}

// GetResults 返回扫描结果；数据库故障向上返回，避免把错误伪装成“无漏洞”。
func (e *Engine) GetResults(ctx context.Context, taskID string) (map[string]interface{}, error) {
	results, err := e.store.ListResults(ctx, taskID)
	if err != nil {
		e.log.Error("读取扫描结果失败", zap.String("task", taskID), zap.Error(err))
		return nil, err
	}
	if results == nil {
		results = []*models.Vulnerability{}
	}
	return map[string]interface{}{"data": results, "total": len(results)}, nil
}

// ErrInvalidResultStatus 表示漏洞处置状态不在允许集合内。
var ErrInvalidResultStatus = errors.New("漏洞状态不合法")

var resultStatuses = map[string]struct{}{
	"unverified":     {},
	"confirmed":      {},
	"false_positive": {},
	"fixed":          {},
}

// IsValidResultStatus 判断漏洞处置状态是否受支持。
func IsValidResultStatus(status string) bool {
	_, ok := resultStatuses[status]
	return ok
}

// UpdateResultStatus 更新漏洞处置状态；结果不存在时返回 pgx.ErrNoRows。
func (e *Engine) UpdateResultStatus(ctx context.Context, resultID, status string) error {
	status = strings.ToLower(strings.TrimSpace(status))
	if !IsValidResultStatus(status) {
		return ErrInvalidResultStatus
	}
	affected, err := e.store.UpdateResultStatus(ctx, resultID, status)
	if err != nil {
		return err
	}
	if affected == 0 {
		return pgx.ErrNoRows
	}
	e.log.Info("漏洞状态已更新", zap.String("result", resultID), zap.String("status", status))
	return nil
}

// Summary 返回全量任务与漏洞的累计汇总。
func (e *Engine) Summary(ctx context.Context) (*models.ScanSummary, error) {
	return e.store.Summary(ctx)
}

// ConfigInfo 返回可对外展示的运行配置，不包含数据库口令等敏感项。
func (e *Engine) ConfigInfo() map[string]interface{} {
	return map[string]interface{}{
		"version":                e.cfg.Version,
		"log_level":              e.cfg.LogLevel,
		"bind_host":              e.cfg.BindHost,
		"api_port":               e.cfg.APIPort,
		"proxy_port":             e.cfg.ProxyPort,
		"concurrency":            e.cfg.Concurrency,
		"max_tasks":              e.cfg.MaxTasks,
		"retry_times":            e.cfg.RetryTimes,
		"max_depth":              e.cfg.MaxDepth,
		"timeout":                e.cfg.Timeout,
		"max_pages":              e.cfg.MaxPages,
		"rate_limit":             e.cfg.RateLimit,
		"nuclei_rate_limit":      e.cfg.NucleiRateLimit,
		"nuclei_concurrency":     e.cfg.NucleiConcurrency,
		"report_retention":       e.cfg.ReportRetention,
		"templates_dir":          e.cfg.TemplatesDir,
		"official_templates_dir": e.cfg.OfficialTemplatesDir,
		"dashboard_port":         e.cfg.DashboardPort,
	}
}

func splitTargets(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';'
	})
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		value := strings.TrimSpace(field)
		if value == "" {
			continue
		}
		out = append(out, value)
	}
	return out
}

func asString(v interface{}) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

func intValue(v interface{}, fallback int) int {
	switch value := v.(type) {
	case float64:
		return int(value)
	case int:
		return value
	case json.Number:
		if parsed, err := value.Int64(); err == nil {
			return int(parsed)
		}
	}
	return fallback
}

func stringSlice(v interface{}) []string {
	items, ok := v.([]interface{})
	if !ok {
		if list, ok := v.([]string); ok {
			return list
		}
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parseHeaders(req map[string]interface{}) map[string]string {
	headers := make(map[string]string)

	rawHeaders := asString(req["headers"])
	if rawHeaders != "" {
		var parsed map[string]string
		if err := json.Unmarshal([]byte(rawHeaders), &parsed); err == nil {
			for k, v := range parsed {
				headers[k] = v
			}
		}
	}
	if cookies := strings.TrimSpace(asString(req["cookies"])); cookies != "" {
		headers["Cookie"] = cookies
	}
	return headers
}

func truncate(value string, maxLen int) string {
	if len(value) <= maxLen {
		return value
	}
	return value[:maxLen] + "..."
}
