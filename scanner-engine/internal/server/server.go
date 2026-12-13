package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"skryx/scanner/internal/auth"
	"skryx/scanner/internal/engine"
	"skryx/scanner/internal/report"
	"skryx/scanner/internal/sqlmap"
	tplindex "skryx/scanner/internal/templates"
)

// Server 组合扫描引擎 API 与 SQLMap 子进程管理接口。
type Server struct {
	engine        *engine.Engine
	sqlmapManager *sqlmap.Manager
	sqlmapClient  *sqlmap.Client
	auth          *auth.Manager
	log           *zap.Logger
}

func New(eng *engine.Engine, mgr *sqlmap.Manager, client *sqlmap.Client, authManager *auth.Manager, log *zap.Logger) *Server {
	return &Server{engine: eng, sqlmapManager: mgr, sqlmapClient: client, auth: authManager, log: log}
}

// Router 构建 chi 路由，并挂载 SQLMap 的 ServeMux 元数据接口。
// 除健康检查与登录接口外，所有路径由认证中间件统一守卫。
func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(90 * time.Second))

	r.Get("/health", s.handleHealth)
	r.Get("/health/live", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	r.Route("/api", func(r chi.Router) {
		r.Get("/auth/status", s.handleAuthStatus)
		r.Post("/auth/setup", s.handleAuthSetup)
		r.Post("/auth/login", s.handleAuthLogin)
		r.Post("/auth/logout", s.handleAuthLogout)
		r.Post("/auth/password", s.handleAuthPassword)

		r.Post("/scan/start", s.handleStartScan)
		r.Get("/scan/status", s.handleScanStatus)
		r.Get("/scan/summary", s.handleScanSummary)
		r.Get("/scan/results", s.handleScanResults)
		r.Patch("/scan/results/{resultID}/status", s.handleUpdateResultStatus)
		r.Post("/scan/stop", s.handleStopScan)
		r.Get("/scan/tasks", s.handleListTasks)
		r.Get("/scan/tasks/{taskID}", s.handleGetTask)
		r.Post("/scan/tasks/{taskID}/stop", s.handleStopTask)

		r.Get("/system/config", s.handleSystemConfig)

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
		r.HandleFunc("/sqlmap/proxy/*", s.sqlmapManager.ProxyHandler())
	})

	// SQLMap 元数据接口基于 *http.ServeMux 实现，使用根 ServeMux 组合。
	root := http.NewServeMux()
	s.sqlmapManager.RegisterMetadataHandlers(root)
	root.Handle("/", r)
	return s.auth.Middleware(root)
}

func (s *Server) handleStartScan(w http.ResponseWriter, r *http.Request) {
	var req map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	result, err := s.engine.StartScan(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleScanStatus(w http.ResponseWriter, r *http.Request) {
	status, err := s.engine.GetStatus(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "读取扫描状态失败"})
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleScanSummary(w http.ResponseWriter, r *http.Request) {
	summary, err := s.engine.Summary(r.Context())
	if err != nil {
		s.log.Error("查询扫描汇总失败", zap.Error(err))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "读取扫描汇总失败"})
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleScanResults(w http.ResponseWriter, r *http.Request) {
	taskID := r.URL.Query().Get("task_id")
	if taskID == "" {
		taskID = r.URL.Query().Get("taskId")
	}
	result, err := s.engine.GetResults(r.Context(), taskID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "读取扫描结果失败"})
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
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if err := s.engine.UpdateResultStatus(r.Context(), resultID, req.Status); err != nil {
		switch {
		case errors.Is(err, engine.ErrInvalidResultStatus):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		case errors.Is(err, pgx.ErrNoRows):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "漏洞不存在"})
		default:
			s.log.Error("更新漏洞状态失败", zap.String("result", resultID), zap.Error(err))
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "更新漏洞状态失败"})
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated", "resultId": resultID})
}

func (s *Server) handleSystemConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{"data": s.engine.ConfigInfo()})
}

func (s *Server) handleStopScan(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.StopScan(r.Context()); err != nil {
		s.log.Warn("停止扫描失败", zap.Error(err))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stopped"})
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	page := parseIntQuery(r.URL.Query().Get("page"), 1)
	pageSize := parseIntQuery(r.URL.Query().Get("page_size"), 20)
	status := r.URL.Query().Get("status")

	result, err := s.engine.ListTasks(r.Context(), status, page, pageSize)
	if err != nil {
		s.log.Error("查询任务列表失败", zap.Error(err))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleGetTask(w http.ResponseWriter, r *http.Request) {
	taskID := chi.URLParam(r, "taskID")
	result, err := s.engine.GetTask(r.Context(), taskID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "任务不存在"})
			return
		}
		s.log.Error("查询任务详情失败", zap.String("task", taskID), zap.Error(err))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleStopTask(w http.ResponseWriter, r *http.Request) {
	taskID := chi.URLParam(r, "taskID")
	if err := s.engine.StopTask(r.Context(), taskID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "任务不存在"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stopped", "taskId": taskID})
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
	writeJSON(w, http.StatusOK, s.engine.SearchTemplates(tplindex.Query{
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
	writeJSON(w, http.StatusOK, s.engine.ProxyStatus())
}

func (s *Server) handleProxyCA(w http.ResponseWriter, _ *http.Request) {
	data, filename, err := s.engine.ProxyCACertificate()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "MITM CA 尚未生成，请运行 scanner.exe -generate-ca"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeDownload(w, "application/x-x509-ca-cert", filename, data)
}

func (s *Server) handleListProxyFlows(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	result, err := s.engine.ListProxyFlows(r.Context(),
		values.Get("host"), values.Get("method"), values.Get("search"),
		parseIntQuery(values.Get("page"), 1), parseIntQuery(values.Get("page_size"), 20))
	if err != nil {
		s.log.Error("查询代理流量失败", zap.Error(err))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleGetProxyFlow(w http.ResponseWriter, r *http.Request) {
	flowID := chi.URLParam(r, "flowID")
	flow, err := s.engine.GetProxyFlow(r.Context(), flowID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "流量记录不存在"})
			return
		}
		s.log.Error("查询代理流量详情失败", zap.String("flow", flowID), zap.Error(err))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"data": flow})
}

func (s *Server) handleClearProxyFlows(w http.ResponseWriter, r *http.Request) {
	deleted, err := s.engine.ClearProxyFlows(r.Context())
	if err != nil {
		s.log.Error("清空代理流量失败", zap.Error(err))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"deleted": deleted})
}

func (s *Server) handleProxyFlowScan(w http.ResponseWriter, r *http.Request) {
	flowID := chi.URLParam(r, "flowID")
	result, err := s.engine.StartScanFromFlow(r.Context(), flowID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "流量记录不存在"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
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
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	req.TaskID = strings.TrimSpace(req.TaskID)
	if req.TaskID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "task_id 不能为空"})
		return
	}

	meta, err := s.engine.CreateReport(r.Context(), req.TaskID, req.Title)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "任务不存在"})
			return
		}
		s.log.Error("生成报告失败", zap.String("task", req.TaskID), zap.Error(err))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"data": meta})
}

func (s *Server) handleListReports(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	result, err := s.engine.ListReports(r.Context(), values.Get("task_id"),
		parseIntQuery(values.Get("page"), 1), parseIntQuery(values.Get("page_size"), 20))
	if err != nil {
		s.log.Error("查询报告列表失败", zap.Error(err))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleGetReport(w http.ResponseWriter, r *http.Request) {
	reportID := chi.URLParam(r, "reportID")
	snapshot, err := s.engine.GetReport(r.Context(), reportID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "报告不存在"})
			return
		}
		s.log.Error("查询报告失败", zap.String("report", reportID), zap.Error(err))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"data": snapshot})
}

func (s *Server) handleDeleteReport(w http.ResponseWriter, r *http.Request) {
	reportID := chi.URLParam(r, "reportID")
	if err := s.engine.DeleteReport(r.Context(), reportID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "报告不存在"})
			return
		}
		s.log.Error("删除报告失败", zap.String("report", reportID), zap.Error(err))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "reportId": reportID})
}

func (s *Server) handleReportHTML(w http.ResponseWriter, r *http.Request) {
	reportID := chi.URLParam(r, "reportID")
	data, filename, err := s.engine.ReportHTML(r.Context(), reportID)
	if err != nil {
		s.writeReportError(w, reportID, err)
		return
	}
	writeDownload(w, "text/html; charset=utf-8", filename, data)
}

func (s *Server) handleReportPDF(w http.ResponseWriter, r *http.Request) {
	reportID := chi.URLParam(r, "reportID")
	data, filename, err := s.engine.ReportPDF(r.Context(), reportID)
	if err != nil {
		s.writeReportError(w, reportID, err)
		return
	}
	writeDownload(w, "application/pdf", filename, data)
}

func (s *Server) writeReportError(w http.ResponseWriter, reportID string, err error) {
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "报告不存在"})
		return
	}
	if errors.Is(err, report.ErrRendererUnavailable) {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": err.Error()})
		return
	}
	s.log.Error("导出报告失败", zap.String("report", reportID), zap.Error(err))
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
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
	report := s.engine.Health(r.Context())
	status := http.StatusOK
	if report.Status != "ok" {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, report)
}
