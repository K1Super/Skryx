package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"skryx/scanner/internal/app"
	"skryx/scanner/internal/auth"
	"skryx/scanner/internal/metrics"
	"skryx/scanner/internal/report"
	"skryx/scanner/internal/scan"
	"skryx/scanner/internal/sqlmap"
	tplindex "skryx/scanner/internal/templates"
	"skryx/scanner/internal/webui"
)

// Server 组合应用服务与 SQLMap 子进程管理接口。
type Server struct {
	app           *app.App
	sqlmapManager *sqlmap.Manager
	sqlmapClient  *sqlmap.Client
	auth          *auth.Manager
	log           *zap.Logger
	metrics       *metrics.Registry
}

func New(application *app.App, mgr *sqlmap.Manager, client *sqlmap.Client, authManager *auth.Manager, log *zap.Logger) *Server {
	return &Server{
		app: application, sqlmapManager: mgr, sqlmapClient: client,
		auth: authManager, log: log, metrics: metrics.New(),
	}
}

// Router 构建 chi 路由，并挂载 SQLMap 的 ServeMux 元数据接口。
// 除健康检查与登录接口外，所有路径由认证中间件统一守卫。
func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	timeout := middleware.Timeout(90 * time.Second)
	r.Use(func(next http.Handler) http.Handler {
		timed := timeout(next)
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			// SSE 是长连接，不能被全局请求超时中断。
			if req.URL.Path == "/api/stream" {
				next.ServeHTTP(w, req)
				return
			}
			timed.ServeHTTP(w, req)
		})
	})

	r.Get("/health", s.handleHealth)
	r.Get("/health/live", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	// 指标只在回环暴露，配合 Prometheus 抓取；由 auth 的公开路径规则放行。
	r.Get("/metrics", s.handleMetrics)

	r.Route("/api", func(r chi.Router) {
		r.Get("/auth/status", s.handleAuthStatus)
		r.Post("/auth/setup", s.handleAuthSetup)
		r.Post("/auth/login", s.handleAuthLogin)
		r.Post("/auth/logout", s.handleAuthLogout)
		r.Post("/auth/password", s.handleAuthPassword)
		r.Get("/stream", s.handleStream)

		r.Post("/scan/start", s.handleStartScan)
		r.Get("/scan/status", s.handleScanStatus)
		r.Get("/scan/summary", s.handleScanSummary)
		r.Get("/scan/results", s.handleScanResults)
		r.Patch("/scan/results/{resultID}/status", s.handleUpdateResultStatus)
		r.Post("/scan/stop", s.handleStopScan)
		r.Get("/scan/tasks", s.handleListTasks)
		r.Get("/scan/tasks/{taskID}", s.handleGetTask)
		r.Post("/scan/tasks/{taskID}/stop", s.handleStopTask)

		r.Get("/assets", s.handleListAssets)
		r.Post("/assets", s.handleCreateAsset)
		r.Get("/authorizations", s.handleListAuthorizations)
		r.Post("/authorizations", s.handleCreateAuthorization)
		r.Post("/authorizations/{authzID}/revoke", s.handleRevokeAuthorization)

		r.Get("/findings/stats", s.handleFindingsStats)
		r.Get("/findings/{findingID}", s.handleGetFinding)
		r.Post("/findings/{findingID}/verify", s.handleVerifyFinding)
		r.Get("/findings/{findingID}/verifications", s.handleListVerifications)
		r.Post("/findings/{findingID}/exploit", s.handleRunExploit)
		r.Get("/findings/{findingID}/exploit-runs", s.handleListExploitRuns)
		r.Get("/exploit-runs/{runID}", s.handleGetExploitRun)
		r.Post("/approvals", s.handleCreateApproval)
		r.Get("/approvals", s.handleListApprovals)
		r.Post("/approvals/{approvalID}/approve", s.handleApproveApproval)
		r.Post("/approvals/{approvalID}/revoke", s.handleRevokeApproval)
		r.Get("/evidence/{evidenceID}", s.handleGetEvidence)
		r.Get("/evidence/{evidenceID}/content", s.handleEvidenceContent)
		r.Get("/oast/interactions", s.handleListOASTInteractions)

		r.Get("/shield/policies", s.handleListShieldPolicies)
		r.Post("/shield/policies", s.handleCreateShieldPolicy)
		r.Get("/shield/events", s.handleListShieldEvents)
		r.Get("/shield/sites", s.handleListShieldSites)
		r.Post("/shield/sites", s.handleCreateShieldSite)
		r.Get("/shield/sites/{siteID}", s.handleGetShieldSite)
		r.Patch("/shield/sites/{siteID}", s.handleUpdateShieldSite)
		r.Delete("/shield/sites/{siteID}", s.handleDeleteShieldSite)
		r.Post("/shield/sites/{siteID}/verify", s.handleVerifyShieldHostname)

		r.Get("/shield/proposals", s.handleListLoopProposals)
		r.Post("/shield/proposals", s.handleCreateLoopProposal)
		r.Get("/shield/proposals/{proposalID}", s.handleGetLoopProposal)
		r.Post("/shield/proposals/{proposalID}/compile", s.handleCompileLoopProposal)
		r.Post("/shield/proposals/{proposalID}/reject", s.handleRejectLoopProposal)
		r.Post("/shield/proposals/{proposalID}/deploy", s.handleDeployLoopProposal)
		r.Post("/shield/proposals/{proposalID}/promote", s.handlePromoteLoopProposal)
		r.Post("/shield/proposals/{proposalID}/retire", s.handleRetireLoopProposal)
		r.Post("/shield/proposals/{proposalID}/replay", s.handleReplayLoopProposal)
		r.Get("/shield/proposals/{proposalID}/replays", s.handleListLoopReplays)
		r.Get("/shield/replays/{replayID}", s.handleGetLoopReplay)
		r.Get("/shield/loop/stats", s.handleLoopStats)
		r.Get("/shield/sites/{siteID}/replay-samples", s.handleReplaySampleStats)
		r.Post("/shield/sites/{siteID}/replay-samples", s.handleImportReplaySamples)
		r.Post("/shield/sites/{siteID}/replay-samples/from-events", s.handleImportReplaySamplesFromEvents)

		r.Post("/replays", s.handleCreateReplay)
		r.Get("/replays", s.handleListReplays)
		r.Get("/replays/{replayID}", s.handleGetReplay)

		r.Get("/system/config", s.handleSystemConfig)
		r.Get("/system/metrics", s.handleSystemMetrics)
		r.Get("/system/alerts", s.handleSystemAlerts)
		r.Get("/system/kill-switch", s.handleGetKillSwitch)
		r.Post("/system/kill-switch", s.handleSetKillSwitch)

		r.Get("/templates", s.handleTemplates)

		r.Post("/reports", s.handleCreateReport)
		r.Get("/reports", s.handleListReports)
		r.Get("/reports/{reportID}", s.handleGetReport)
		r.Delete("/reports/{reportID}", s.handleDeleteReport)
		r.Get("/reports/{reportID}/html", s.handleReportHTML)
		r.Get("/reports/{reportID}/pdf", s.handleReportPDF)

		r.Get("/proxy/status", s.handleProxyStatus)
		r.Get("/proxy/ca", s.handleProxyCA)
		r.Get("/proxy/flows", s.handleListProxyFlows)
		r.Get("/proxy/flows/{flowID}", s.handleGetProxyFlow)
		r.Delete("/proxy/flows", s.handleClearProxyFlows)
		r.Post("/proxy/flows/{flowID}/scan", s.handleProxyFlowScan)

		r.Get("/sqlmap/status", s.sqlmapManager.StatusHandler)
		r.Post("/sqlmap/quick-start", s.sqlmapClient.QuickStartHandler)
		// 破坏性操作使用 POST/DELETE，避免 GET 被预取或跨站触发。
		r.Post("/sqlmap/tasks/{taskID}/stop", s.handleSqlmapScanStop)
		r.Post("/sqlmap/tasks/{taskID}/kill", s.handleSqlmapScanKill)
		r.Delete("/sqlmap/tasks/{taskID}", s.handleSqlmapTaskDelete)
		r.HandleFunc("/sqlmap/proxy/*", s.sqlmapManager.ProxyHandler())
	})

	// SQLMap 元数据接口基于 *http.ServeMux 实现，使用根 ServeMux 组合。
	root := http.NewServeMux()
	s.sqlmapManager.RegisterMetadataHandlers(root)
	root.Handle("/", r)

	// 内嵌控制台：未匹配的 API 路径返回 JSON 404，其余路径回退到 SPA。
	if ui, err := webui.Handler(); err == nil {
		r.NotFound(func(w http.ResponseWriter, req *http.Request) {
			if strings.HasPrefix(req.URL.Path, "/api/") {
				writeError(w, req, http.StatusNotFound, "接口不存在")
				return
			}
			ui.ServeHTTP(w, req)
		})
	}

	// request-id、访问日志与 panic 兜底覆盖全部路由，包括元数据接口与被拒绝的请求。
	return middleware.Recoverer(middleware.RequestID(s.accessLog(s.auth.Middleware(root))))
}

// accessLog 输出结构化访问日志并回写 X-Request-Id，供事故按请求串联。
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		reqID := middleware.GetReqID(r.Context())
		if reqID != "" {
			w.Header().Set("X-Request-Id", reqID)
		}
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		route := "unmatched"
		if routeContext := chi.RouteContext(r.Context()); routeContext != nil {
			if pattern := routeContext.RoutePattern(); pattern != "" {
				route = pattern
			}
		}
		s.metrics.ObserveHTTP(r.Method, route, ww.Status(), time.Since(started))
		s.log.Info("http 请求",
			zap.String("request_id", reqID),
			zap.String("method", r.Method),
			zap.String("path", r.URL.Path),
			zap.Int("status", ww.Status()),
			zap.Int64("duration_ms", time.Since(started).Milliseconds()),
		)
	})
}

func (s *Server) handleStartScan(w http.ResponseWriter, r *http.Request) {
	var req map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid request body")
		return
	}

	result, err := s.app.Scan.StartScan(r.Context(), req)
	if err != nil {
		switch {
		case errors.Is(err, scan.ErrInvalidScanRequest):
			writeError(w, r, http.StatusBadRequest, err.Error())
		case errors.Is(err, scan.ErrUnauthorizedTarget):
			writeErrorCode(w, r, http.StatusForbidden, errCodeTargetNotAuthorized, err.Error())
		case errors.Is(err, scan.ErrKillSwitch):
			writeErrorCode(w, r, http.StatusServiceUnavailable, errCodeKillSwitch, err.Error())
		case errors.Is(err, scan.ErrQueueFull):
			writeErrorCode(w, r, http.StatusTooManyRequests, errCodeQueueFull, err.Error())
		default:
			s.log.Error("创建扫描任务失败", zap.Error(err))
			writeError(w, r, http.StatusInternalServerError, "创建扫描任务失败")
		}
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleScanStatus(w http.ResponseWriter, r *http.Request) {
	status, err := s.app.Scan.GetStatus(r.Context())
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "读取扫描状态失败")
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleScanSummary(w http.ResponseWriter, r *http.Request) {
	summary, err := s.app.Scan.Summary(r.Context())
	if err != nil {
		s.log.Error("查询扫描汇总失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "读取扫描汇总失败")
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleScanResults(w http.ResponseWriter, r *http.Request) {
	taskID := r.URL.Query().Get("task_id")
	if taskID == "" {
		taskID = r.URL.Query().Get("taskId")
	}
	result, err := s.app.Scan.GetResults(r.Context(), taskID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "读取扫描结果失败")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleUpdateResultStatus(w http.ResponseWriter, r *http.Request) {
	resultID := chi.URLParam(r, "resultID")
	var req struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.app.Scan.UpdateResultStatus(r.Context(), resultID, req.Status); err != nil {
		switch {
		case errors.Is(err, scan.ErrInvalidResultStatus):
			writeError(w, r, http.StatusBadRequest, err.Error())
		case errors.Is(err, pgx.ErrNoRows):
			writeError(w, r, http.StatusNotFound, "漏洞不存在")
		default:
			s.log.Error("更新漏洞状态失败", zap.String("result", resultID), zap.Error(err))
			writeError(w, r, http.StatusInternalServerError, "更新漏洞状态失败")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated", "resultId": resultID})
}

func (s *Server) handleSystemConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{"data": s.app.ConfigInfo()})
}

func (s *Server) handleStopScan(w http.ResponseWriter, r *http.Request) {
	if err := s.app.Scan.StopScan(r.Context()); err != nil {
		s.log.Warn("停止扫描失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "停止扫描失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stopped"})
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	page := parseIntQuery(r.URL.Query().Get("page"), 1)
	pageSize := parseIntQuery(r.URL.Query().Get("page_size"), 20)
	status := r.URL.Query().Get("status")

	result, err := s.app.Scan.ListTasks(r.Context(), status, page, pageSize)
	if err != nil {
		s.log.Error("查询任务列表失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "查询任务列表失败")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleGetTask(w http.ResponseWriter, r *http.Request) {
	taskID := chi.URLParam(r, "taskID")
	result, err := s.app.Scan.GetTask(r.Context(), taskID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "任务不存在")
			return
		}
		s.log.Error("查询任务详情失败", zap.String("task", taskID), zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "查询任务详情失败")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleStopTask(w http.ResponseWriter, r *http.Request) {
	taskID := chi.URLParam(r, "taskID")
	if err := s.app.Scan.StopTask(r.Context(), taskID); err != nil {
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			writeError(w, r, http.StatusNotFound, "任务不存在")
		case errors.Is(err, scan.ErrTaskFinished):
			writeError(w, r, http.StatusConflict, err.Error())
		default:
			s.log.Error("终止任务失败", zap.String("task", taskID), zap.Error(err))
			writeError(w, r, http.StatusInternalServerError, "终止任务失败")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stopped", "taskId": taskID})
}

// handleSqlmapScanStop 停止 sqlmap 任务；破坏性操作统一走 POST。
func (s *Server) handleSqlmapScanStop(w http.ResponseWriter, r *http.Request) {
	taskID := chi.URLParam(r, "taskID")
	if !validSqlmapTaskID(taskID) {
		writeError(w, r, http.StatusBadRequest, "task id 不合法")
		return
	}
	if err := s.sqlmapClient.ScanStop(r.Context(), taskID); err != nil {
		s.writeSqlmapError(w, r, taskID, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stopped", "taskId": taskID})
}

// handleSqlmapScanKill 强制终止 sqlmap 任务。
func (s *Server) handleSqlmapScanKill(w http.ResponseWriter, r *http.Request) {
	taskID := chi.URLParam(r, "taskID")
	if !validSqlmapTaskID(taskID) {
		writeError(w, r, http.StatusBadRequest, "task id 不合法")
		return
	}
	if err := s.sqlmapClient.ScanKill(r.Context(), taskID); err != nil {
		s.writeSqlmapError(w, r, taskID, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "killed", "taskId": taskID})
}

// handleSqlmapTaskDelete 删除 sqlmap 任务。
func (s *Server) handleSqlmapTaskDelete(w http.ResponseWriter, r *http.Request) {
	taskID := chi.URLParam(r, "taskID")
	if !validSqlmapTaskID(taskID) {
		writeError(w, r, http.StatusBadRequest, "task id 不合法")
		return
	}
	if err := s.sqlmapClient.TaskDelete(r.Context(), taskID); err != nil {
		s.writeSqlmapError(w, r, taskID, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "taskId": taskID})
}

func (s *Server) writeSqlmapError(w http.ResponseWriter, r *http.Request, taskID string, err error) {
	s.log.Error("sqlmap 操作失败", zap.String("task", taskID), zap.Error(err))
	writeError(w, r, http.StatusBadGateway, "sqlmap 操作失败")
}

// validSqlmapTaskID 校验 sqlmapapi 任务 ID（十六进制字符串）。
func validSqlmapTaskID(taskID string) bool {
	if len(taskID) < 4 || len(taskID) > 64 {
		return false
	}
	for _, r := range taskID {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}

func parseIntQuery(value string, fallback int) int {
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 1 {
		return fallback
	}
	return parsed
}

// handleTemplates 提供模板中心的分页查询，tags 与 severity 使用逗号分隔。
func (s *Server) handleTemplates(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	writeJSON(w, http.StatusOK, s.app.Scan.SearchTemplates(tplindex.Query{
		Source:     values.Get("source"),
		Type:       values.Get("type"),
		Search:     values.Get("search"),
		Severities: splitCSV(values.Get("severity")),
		Tags:       splitCSV(values.Get("tags")),
		Page:       parseIntQuery(values.Get("page"), 1),
		PageSize:   parseIntQuery(values.Get("page_size"), 20),
	}))
}

func splitCSV(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	items := strings.Split(value, ",")
	out := make([]string, 0, len(items))
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func (s *Server) handleProxyStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.app.Flow.Status())
}

func (s *Server) handleProxyCA(w http.ResponseWriter, r *http.Request) {
	data, filename, err := s.app.Flow.CACertificate()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, r, http.StatusNotFound, "MITM CA 尚未生成，请运行 scanner.exe -generate-ca")
			return
		}
		writeError(w, r, http.StatusInternalServerError, "读取 CA 证书失败")
		return
	}
	writeDownload(w, "application/x-x509-ca-cert", filename, data)
}

func (s *Server) handleListProxyFlows(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	result, err := s.app.Flow.List(r.Context(),
		values.Get("host"), values.Get("method"), values.Get("search"),
		parseIntQuery(values.Get("page"), 1), parseIntQuery(values.Get("page_size"), 20))
	if err != nil {
		s.log.Error("查询代理流量失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "查询代理流量失败")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleGetProxyFlow(w http.ResponseWriter, r *http.Request) {
	flowID := chi.URLParam(r, "flowID")
	flow, err := s.app.Flow.Get(r.Context(), flowID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "流量记录不存在")
			return
		}
		s.log.Error("查询代理流量详情失败", zap.String("flow", flowID), zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "查询流量详情失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"data": flow})
}

func (s *Server) handleClearProxyFlows(w http.ResponseWriter, r *http.Request) {
	deleted, err := s.app.Flow.Clear(r.Context())
	if err != nil {
		s.log.Error("清空代理流量失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "清空代理流量失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"deleted": deleted})
}

func (s *Server) handleProxyFlowScan(w http.ResponseWriter, r *http.Request) {
	flowID := chi.URLParam(r, "flowID")
	var req struct {
		AuthzID string `json:"authzId"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req)
	result, err := s.app.Flow.StartScanFromFlow(r.Context(), flowID, strings.TrimSpace(req.AuthzID))
	if err != nil {
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			writeError(w, r, http.StatusNotFound, "流量记录不存在")
		case errors.Is(err, scan.ErrInvalidScanRequest):
			writeError(w, r, http.StatusBadRequest, err.Error())
		case errors.Is(err, scan.ErrUnauthorizedTarget):
			writeErrorCode(w, r, http.StatusForbidden, errCodeTargetNotAuthorized, err.Error())
		case errors.Is(err, scan.ErrKillSwitch):
			writeErrorCode(w, r, http.StatusServiceUnavailable, errCodeKillSwitch, err.Error())
		case errors.Is(err, scan.ErrQueueFull):
			writeErrorCode(w, r, http.StatusTooManyRequests, errCodeQueueFull, err.Error())
		default:
			s.log.Error("从流量创建扫描失败", zap.String("flow", flowID), zap.Error(err))
			writeError(w, r, http.StatusInternalServerError, "从流量创建扫描失败")
		}
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleCreateReport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID string `json:"task_id"`
		Title  string `json:"title"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid request body")
		return
	}
	req.TaskID = strings.TrimSpace(req.TaskID)
	if req.TaskID == "" {
		writeError(w, r, http.StatusBadRequest, "task_id 不能为空")
		return
	}

	meta, err := s.app.Report.Create(r.Context(), req.TaskID, req.Title)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "任务不存在")
			return
		}
		s.log.Error("生成报告失败", zap.String("task", req.TaskID), zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "生成报告失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"data": meta})
}

func (s *Server) handleListReports(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	result, err := s.app.Report.List(r.Context(), values.Get("task_id"),
		parseIntQuery(values.Get("page"), 1), parseIntQuery(values.Get("page_size"), 20))
	if err != nil {
		s.log.Error("查询报告列表失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "查询报告列表失败")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleGetReport(w http.ResponseWriter, r *http.Request) {
	reportID := chi.URLParam(r, "reportID")
	snapshot, err := s.app.Report.Get(r.Context(), reportID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "报告不存在")
			return
		}
		s.log.Error("查询报告失败", zap.String("report", reportID), zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "查询报告失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"data": snapshot})
}

func (s *Server) handleDeleteReport(w http.ResponseWriter, r *http.Request) {
	reportID := chi.URLParam(r, "reportID")
	if err := s.app.Report.Delete(r.Context(), reportID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "报告不存在")
			return
		}
		s.log.Error("删除报告失败", zap.String("report", reportID), zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "删除报告失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "reportId": reportID})
}

func (s *Server) handleReportHTML(w http.ResponseWriter, r *http.Request) {
	reportID := chi.URLParam(r, "reportID")
	data, filename, err := s.app.Report.HTML(r.Context(), reportID)
	if err != nil {
		s.writeReportError(w, r, reportID, err)
		return
	}
	writeDownload(w, "text/html; charset=utf-8", filename, data)
}

func (s *Server) handleReportPDF(w http.ResponseWriter, r *http.Request) {
	reportID := chi.URLParam(r, "reportID")
	data, filename, err := s.app.Report.PDF(r.Context(), reportID)
	if err != nil {
		s.writeReportError(w, r, reportID, err)
		return
	}
	writeDownload(w, "application/pdf", filename, data)
}

func (s *Server) writeReportError(w http.ResponseWriter, r *http.Request, reportID string, err error) {
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "报告不存在")
		return
	}
	if errors.Is(err, report.ErrRendererUnavailable) {
		writeError(w, r, http.StatusNotImplemented, "PDF 渲染器不可用")
		return
	}
	s.log.Error("导出报告失败", zap.String("report", reportID), zap.Error(err))
	writeError(w, r, http.StatusInternalServerError, "导出报告失败")
}

func writeDownload(w http.ResponseWriter, contentType, filename string, data []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	report := s.app.Health(r.Context())
	status := http.StatusOK
	if report.Status != "ok" {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, report)
}
