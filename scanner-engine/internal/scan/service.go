// Package scan 是扫描领域的应用服务：任务生命周期、队列投递、结果查询与执行流水线。
package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"go.uber.org/zap"

	"skryx/scanner/internal/config"
	"skryx/scanner/internal/templates"
	"skryx/scanner/models"
)

// 对外错误语义：API 层据此映射 HTTP 状态码，不再用字符串前缀猜测。
var (
	ErrInvalidScanRequest  = errors.New("扫描请求参数不合法")
	ErrUnauthorizedTarget  = errors.New("目标未通过授权校验")
	ErrQueueFull           = errors.New("任务队列已满，请等待现有任务完成")
	ErrTaskFinished        = errors.New("任务已结束，无法终止")
	ErrInvalidResultStatus = errors.New("漏洞状态不合法")
	ErrInvalidFindingID    = errors.New("finding_id 必须为 UUID")
	ErrKillSwitch          = errors.New("Kill Switch 已启用，拒绝创建新任务")
)

// AuthorizationChecker 校验目标是否在授权范围内。
// 由 offense 域实现，scan 只依赖窄接口，避免领域间反向依赖。
type AuthorizationChecker interface {
	Check(ctx context.Context, authzID, target string) error
}

// EgressRegistry 签发与释放任务级出站令牌。
type EgressRegistry interface {
	Register(ctx context.Context, taskID, authzID string, ttl time.Duration) (token, proxyURL string, err error)
	Release(token string)
}

// QueueName 是 River 扫描队列名称，组合根注册 worker 时复用。
const QueueName = "scan"

// Store 是扫描领域所需的持久化能力。
type Store interface {
	WorkerStore
	Begin(ctx context.Context) (pgx.Tx, error)
	CreateTaskTx(ctx context.Context, tx pgx.Tx, task *models.ScanTask) error
	CountActiveTasks(ctx context.Context) (int, error)
	MarkStopped(ctx context.Context, taskID string) (bool, error)
	LatestTask(ctx context.Context) (*models.ScanTask, error)
	LatestActiveTask(ctx context.Context) (*models.ScanTask, error)
	ListTasks(ctx context.Context, status string, limit, offset int) ([]*models.ScanTask, int, error)
	ListResults(ctx context.Context, taskID string) ([]*models.Vulnerability, error)
	GetVulnerability(ctx context.Context, id string) (*models.Vulnerability, error)
	FindingsStats(ctx context.Context, taskID string) (*models.FindingsStats, error)
	UpdateResultStatus(ctx context.Context, resultID, status string) (int64, error)
	Summary(ctx context.Context) (*models.ScanSummary, error)
}

// Service 负责扫描任务编排与查询。
type Service struct {
	cfg           *config.Config
	log           *zap.Logger
	store         Store
	river         *river.Client[pgx.Tx]
	templateIndex *templates.Index
	authorizer    AuthorizationChecker
	egress        EgressRegistry
	killSwitch    atomic.Bool

	startTime time.Time
}

// New 创建扫描服务；River 客户端、授权校验器与出站注册表由组合根构建后注入。
func New(st Store, riverClient *river.Client[pgx.Tx], templateIndex *templates.Index, authorizer AuthorizationChecker, egress EgressRegistry, cfg *config.Config, log *zap.Logger) *Service {
	return &Service{
		cfg:           cfg,
		log:           log,
		store:         st,
		river:         riverClient,
		templateIndex: templateIndex,
		authorizer:    authorizer,
		egress:        egress,
		startTime:     time.Now(),
	}
}

var resultStatuses = map[string]struct{}{
	"new":            {},
	"verifying":      {},
	"verified":       {},
	"exploitable":    {},
	"false_positive": {},
	"fixed":          {},
}

// IsValidResultStatus 判断漏洞处置状态是否受支持。
func IsValidResultStatus(status string) bool {
	_, ok := resultStatuses[status]
	return ok
}

// StartScan 创建任务并投递 River 队列。
func (s *Service) StartScan(ctx context.Context, req map[string]interface{}) (map[string]interface{}, error) {
	if s.killSwitch.Load() {
		return nil, ErrKillSwitch
	}
	parsed, err := s.parseScanRequest(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidScanRequest, err)
	}

	// 授权校验在服务层执行；worker 与后续出站层还会再次校验。
	if s.authorizer == nil {
		return nil, fmt.Errorf("%w: 授权校验器未初始化", ErrUnauthorizedTarget)
	}
	for _, target := range parsed.targets {
		if err := s.authorizer.Check(ctx, parsed.authzID, target); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnauthorizedTarget, err)
		}
	}

	active, err := s.store.CountActiveTasks(ctx)
	if err != nil {
		return nil, fmt.Errorf("查询任务队列失败: %w", err)
	}
	if active >= s.cfg.MaxTasks {
		return nil, ErrQueueFull
	}

	task := &models.ScanTask{
		ID:           uuid.NewString(),
		Name:         parsed.name,
		Target:       parsed.targetRaw,
		TargetType:   parsed.targetType,
		Status:       "pending",
		AuthzID:      parsed.authzID,
		Scope:        parsed.scope,
		ExcludePaths: parsed.excludePaths,
		Concurrency:  parsed.concurrency,
		MaxDepth:     parsed.maxDepth,
		Timeout:      parsed.timeout,
		TemplateSet:  parsed.templateSet,
		TemplateKeys: parsed.templateKeys,
		Tags:         parsed.tags,
		Severities:   parsed.severities,
		Login:        parsed.login,
		CreatedAt:    time.Now(),
	}

	args := ScanArgs{
		TaskID:        task.ID,
		AuthzID:       parsed.authzID,
		Targets:       parsed.targets,
		MaxDepth:      parsed.maxDepth,
		Timeout:       parsed.timeout,
		MaxPages:      s.cfg.MaxPages,
		Concurrency:   parsed.concurrency,
		Scope:         parsed.scope,
		ExcludePaths:  parsed.excludePaths,
		Tags:          parsed.tags,
		Severities:    parsed.severities,
		TemplateDir:   parsed.templateDir,
		TemplateFiles: parsed.templateFiles,
		Headers:       parsed.headers,
		Login:         parsed.login,
	}

	if s.egress == nil {
		return nil, fmt.Errorf("%w: 出站策略未初始化", ErrUnauthorizedTarget)
	}
	token, proxyURL, err := s.egress.Register(ctx, task.ID, parsed.authzID, 45*time.Minute)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnauthorizedTarget, err)
	}
	keepToken := false
	defer func() {
		if !keepToken {
			s.egress.Release(token)
		}
	}()
	args.EgressToken = token
	args.ProxyURL = proxyURL

	// 任务行与 River 消息必须同事务写入，避免进程崩溃产生“有任务无 job”。
	tx, err := s.store.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("开启扫描任务事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	inserted, err := s.river.InsertTx(ctx, tx, args, &river.InsertOpts{
		Queue:       QueueName,
		MaxAttempts: s.jobAttempts(),
	})
	if err != nil {
		return nil, fmt.Errorf("投递扫描任务失败: %w", err)
	}
	if inserted != nil && inserted.Job != nil {
		task.JobID = inserted.Job.ID
	}
	if err := s.store.CreateTaskTx(ctx, tx, task); err != nil {
		return nil, fmt.Errorf("创建扫描任务失败: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("提交扫描任务失败: %w", err)
	}
	keepToken = true

	s.log.Info("扫描任务已创建",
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
func (s *Service) SearchTemplates(query templates.Query) templates.Result {
	return s.templateIndex.Search(query)
}

// StopScan 取消当前活动任务。
func (s *Service) StopScan(ctx context.Context) error {
	task, err := s.store.LatestActiveTask(ctx)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	return s.StopTask(ctx, task.ID)
}

// StopTask 终止指定任务。
func (s *Service) StopTask(ctx context.Context, taskID string) error {
	task, err := s.store.GetTask(ctx, taskID)
	if err != nil {
		return err
	}
	if task.Status != "pending" && task.Status != "running" {
		return ErrTaskFinished
	}
	// 状态守卫：只有仍处于 pending/running 的任务才能被置为 stopped，
	// 防止把已结束任务改回 stopped，也避免与 worker 收尾互相覆盖。
	stopped, err := s.store.MarkStopped(ctx, taskID)
	if err != nil {
		return err
	}
	if !stopped {
		return ErrTaskFinished
	}
	if task.JobID > 0 {
		if _, err := s.river.JobCancel(ctx, task.JobID); err != nil {
			s.log.Warn("取消 River 任务失败", zap.Int64("job", task.JobID), zap.Error(err))
		}
	}
	return nil
}

// jobAttempts 将重试配置钳制到安全区间，0 或负值会导致任务失败后无法重投。
func (s *Service) jobAttempts() int {
	attempts := s.cfg.RetryTimes
	if attempts < 1 {
		return 1
	}
	if attempts > 5 {
		return 5
	}
	return attempts
}

// ListTasks 分页查询任务历史，status 支持具体状态或 active。
func (s *Service) ListTasks(ctx context.Context, status string, page, pageSize int) (map[string]interface{}, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}

	tasks, total, err := s.store.ListTasks(ctx, status, pageSize, (page-1)*pageSize)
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
func (s *Service) GetTask(ctx context.Context, taskID string) (map[string]interface{}, error) {
	task, err := s.store.GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{"data": task}, nil
}

// GetStatus 返回与 Dashboard 兼容的状态结构；数据库故障向上返回，避免伪装为空闲。
func (s *Service) GetStatus(ctx context.Context) (map[string]interface{}, error) {
	status := "idle"
	vulnCount := 0
	var currentTask interface{}

	task, err := s.store.LatestTask(ctx)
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
		s.log.Warn("读取任务状态失败", zap.Error(err))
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
		"uptime":      time.Since(s.startTime).String(),
	}, nil
}

// GetResults 返回扫描结果；数据库故障向上返回，避免把错误伪装成“无漏洞”。
func (s *Service) GetResults(ctx context.Context, taskID string) (map[string]interface{}, error) {
	results, err := s.store.ListResults(ctx, taskID)
	if err != nil {
		s.log.Error("读取扫描结果失败", zap.String("task", taskID), zap.Error(err))
		return nil, err
	}
	if results == nil {
		results = []*models.Vulnerability{}
	}
	return map[string]interface{}{"data": results, "total": len(results)}, nil
}

// Finding 返回单条发现的完整详情；ID 非法时返回 ErrInvalidFindingID。
func (s *Service) Finding(ctx context.Context, findingID string) (*models.Vulnerability, error) {
	findingID = strings.TrimSpace(findingID)
	if _, err := uuid.Parse(findingID); err != nil {
		return nil, ErrInvalidFindingID
	}
	return s.store.GetVulnerability(ctx, findingID)
}

// FindingsStats 返回发现聚合；taskID 为空时与列表默认口径一致，统计当前任务。
func (s *Service) FindingsStats(ctx context.Context, taskID string) (*models.FindingsStats, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID != "" {
		if _, err := uuid.Parse(taskID); err != nil {
			return nil, ErrInvalidFindingID
		}
	}
	return s.store.FindingsStats(ctx, taskID)
}

// UpdateResultStatus 更新漏洞处置状态；结果不存在时返回 pgx.ErrNoRows。
func (s *Service) UpdateResultStatus(ctx context.Context, resultID, status string) error {
	status = strings.ToLower(strings.TrimSpace(status))
	if !IsValidResultStatus(status) {
		return ErrInvalidResultStatus
	}
	affected, err := s.store.UpdateResultStatus(ctx, resultID, status)
	if err != nil {
		return err
	}
	if affected == 0 {
		return pgx.ErrNoRows
	}
	s.log.Info("漏洞状态已更新", zap.String("result", resultID), zap.String("status", status))
	return nil
}

// SetKillSwitch 启用或停用全局急停。启用时立即取消所有活动任务。
func (s *Service) SetKillSwitch(ctx context.Context, enabled bool) (map[string]interface{}, error) {
	s.killSwitch.Store(enabled)
	stopped := 0
	if enabled {
		tasks, _, err := s.store.ListTasks(ctx, "active", 1000, 0)
		if err != nil {
			return nil, err
		}
		for _, task := range tasks {
			if err := s.StopTask(ctx, task.ID); err == nil {
				stopped++
			}
		}
	}
	return map[string]interface{}{"enabled": enabled, "stopped": stopped}, nil
}

// KillSwitchEnabled 返回当前急停状态。
func (s *Service) KillSwitchEnabled() bool {
	return s.killSwitch.Load()
}

// Summary 返回全量任务与漏洞的累计汇总。
func (s *Service) Summary(ctx context.Context) (*models.ScanSummary, error) {
	return s.store.Summary(ctx)
}
