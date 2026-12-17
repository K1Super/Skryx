package scan

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"go.uber.org/zap"

	"skryx/scanner/internal/config"
	"skryx/scanner/internal/crawler"
	"skryx/scanner/internal/httpclient"
	"skryx/scanner/internal/nuclei"
	tplindex "skryx/scanner/internal/templates"
	"skryx/scanner/models"
)

// WorkerStore 是扫描流水线所需的持久化能力，隔离具体数据库实现以便替换与测试。
type WorkerStore interface {
	MarkRunning(ctx context.Context, taskID string) (bool, error)
	GetTask(ctx context.Context, taskID string) (*models.ScanTask, error)
	FinishTask(ctx context.Context, taskID, status, errMsg string, totalURLs, scannedURLs, vulnCount int) error
	InsertResults(ctx context.Context, vulns []*models.Vulnerability) error
	SaveTargetInfo(ctx context.Context, taskID string, info *models.TargetInfo) error
	UpdateProgress(ctx context.Context, taskID string, totalURLs, scannedURLs, vulnCount int) error
}

// TargetCrawler 发现目标可扫描 URL。
type TargetCrawler interface {
	Start(ctx context.Context, target string, maxDepth, maxPages, timeout, concurrency int, headers map[string]string, proxy string) ([]string, error)
}

// EgressReleaser 在任务结束时释放出站令牌。
type EgressReleaser interface {
	Release(token string)
}

// TemplateScanner 对 URL 执行模板检测。
type TemplateScanner interface {
	Run(ctx context.Context, targets []string, opts nuclei.RunOptions) ([]nuclei.Result, error)
}

// TemplateLookup 提供模板元数据（分类等）。
type TemplateLookup interface {
	LookupByID(id string) (*tplindex.Template, bool)
}

// TargetProber 采集目标基础信息。
type TargetProber interface {
	Do(ctx context.Context, method, rawURL string, headers map[string]string, body []byte) (*httpclient.Response, error)
}

// ScanArgs River 扫描任务参数。
// TemplateFiles 非空时只扫描指定模板；否则扫描 TemplateDir 整集并应用 Tags/Severities 过滤。
type ScanArgs struct {
	TaskID        string            `json:"task_id"`
	AuthzID       string            `json:"authz_id"`
	EgressToken   string            `json:"egress_token"`
	ProxyURL      string            `json:"proxy_url"`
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
	Login         *models.ScanLogin `json:"login,omitempty"`
}

func (ScanArgs) Kind() string { return "scan" }

// NewWorker 组装扫描流水线执行器：HTTP 探测、katana 发现与 nuclei 检测。
func NewWorker(st WorkerStore, cfg *config.Config, templateIndex TemplateLookup, egress EgressReleaser, log *zap.Logger) *Worker {
	return &Worker{
		store:         st,
		cfg:           cfg,
		http:          httpclient.New(cfg),
		crawler:       crawler.New(cfg.KatanaPath, cfg.UserAgent, cfg.Timeout),
		nuclei:        nuclei.NewRunner(cfg.NucleiPath, cfg.NucleiRateLimit, cfg.NucleiConcurrency, cfg.Timeout),
		templateIndex: templateIndex,
		egress:        egress,
		login:         loginRunner{},
		maxPages:      cfg.MaxPages,
		log:           log,
	}
}

// Worker 执行扫描流水线：katana URL 发现 -> nuclei 模板检测 -> 结果入库。
type Worker struct {
	river.WorkerDefaults[ScanArgs]

	store         WorkerStore
	cfg           *config.Config
	http          TargetProber
	crawler       TargetCrawler
	nuclei        TemplateScanner
	templateIndex TemplateLookup
	egress        EgressReleaser
	login         LoginRunner
	maxPages      int
	log           *zap.Logger
}

func (w *Worker) Timeout(*river.Job[ScanArgs]) time.Duration {
	return 30 * time.Minute
}

func (w *Worker) Work(ctx context.Context, job *river.Job[ScanArgs]) error {
	args := job.Args
	if w.egress != nil && args.EgressToken != "" {
		defer w.egress.Release(args.EgressToken)
	}
	started := time.Now()
	marked, markErr := w.store.MarkRunning(ctx, args.TaskID)
	if markErr != nil {
		w.log.Error("更新任务状态失败", zap.String("task", args.TaskID), zap.Error(markErr))
	} else if !marked {
		// 任务已停止或已结束：不再执行，避免残留队列消息重复扫描。
		w.log.Info("任务不在可执行状态，跳过", zap.String("task", args.TaskID))
		return nil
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
			fresh = append(fresh, w.toVulnerability(args.TaskID, args.AuthzID, result))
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

		targetHeaders := args.Headers
		if args.Login != nil && len(args.Login.Steps) > 0 {
			runner := w.login
			if runner == nil {
				runner = loginRunner{}
			}
			session, loginErr := runner.Run(ctx, target, args.Login, args.ProxyURL, args.Timeout)
			if loginErr != nil {
				if ctx.Err() != nil {
					return w.finishStopped(ctx, args.TaskID, totalURLs, scannedURLs, vulnCount)
				}
				wrapped := fmt.Errorf("登录流程失败: %w", loginErr)
				w.finishFailed(ctx, args.TaskID, wrapped, totalURLs, scannedURLs, vulnCount)
				return wrapped
			}
			targetHeaders = mergeScanHeaders(args.Headers, session)
			w.log.Info("登录流程完成", zap.String("task", args.TaskID), zap.String("target", target),
				zap.Int("steps", len(args.Login.Steps)), zap.Bool("session", len(session) > 0))
		}

		info := w.probeTarget(ctx, target, w.prober(args.ProxyURL), targetHeaders)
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

		urls, err := w.crawler.Start(ctx, target, depth, maxPages, args.Timeout, args.Concurrency, targetHeaders, args.ProxyURL)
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
			Headers:       targetHeaders,
			Proxy:         args.ProxyURL,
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

func taskStopped(ctx context.Context, store WorkerStore, taskID string) bool {
	task, err := store.GetTask(context.WithoutCancel(ctx), taskID)
	return err == nil && task.Status == "stopped"
}

func (w *Worker) probeTarget(ctx context.Context, target string, prober TargetProber, headers map[string]string) *models.TargetInfo {
	info := &models.TargetInfo{URL: target, Time: time.Now()}
	resp, err := prober.Do(ctx, "GET", target, headers, nil)
	if err != nil {
		w.log.Debug("目标信息收集失败", zap.String("target", target), zap.Error(err))
		return info
	}
	info.StatusCode = resp.StatusCode
	info.ServerType = resp.Header.Get("Server")
	return info
}

// prober 返回强制走任务代理的探测客户端；未配置代理时回退默认客户端。
func (w *Worker) prober(proxyURL string) TargetProber {
	if proxyURL == "" || w.cfg == nil {
		return w.http
	}
	return httpclient.NewWithProxy(w.cfg, proxyURL)
}

func (w *Worker) toVulnerability(taskID, authzID string, result nuclei.Result) *models.Vulnerability {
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
		ID:                uuid.NewString(),
		TaskID:            taskID,
		AuthzID:           authzID,
		Source:            "scan",
		Type:              result.Name,
		Category:          category,
		Severity:          result.Severity,
		URL:               result.MatchedAt,
		Method:            method,
		Evidence:          evidence,
		Description:       result.Description,
		Solution:          result.Remediation,
		Reference:         result.Reference,
		CVSS:              result.CVSS,
		CWE:               result.CWE,
		CWEID:             result.CWE,
		Confidence:        confidence,
		Status:            "new",
		VerificationState: "none",
		ExploitState:      "none",
		FoundAt:           time.Now(),
		FirstSeen:         time.Now(),
		LastSeen:          time.Now(),
		Tags:              result.Tags,
	}
}

func (w *Worker) finishStopped(ctx context.Context, taskID string, totalURLs, scannedURLs, vulnCount int) error {
	_ = w.store.FinishTask(context.WithoutCancel(ctx), taskID, "stopped", "", totalURLs, scannedURLs, vulnCount)
	w.log.Info("扫描任务已停止", zap.String("task", taskID))
	return nil
}

func (w *Worker) finishFailed(ctx context.Context, taskID string, err error, totalURLs, scannedURLs, vulnCount int) {
	_ = w.store.FinishTask(context.WithoutCancel(ctx), taskID, "failed", err.Error(), totalURLs, scannedURLs, vulnCount)
	w.log.Error("扫描任务失败", zap.String("task", taskID), zap.Error(err))
}
