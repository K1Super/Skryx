package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"skryx/scanner/internal/scan"
)

// handleGetFinding 返回单条发现的完整详情，供独立详情路由直接加载。
func (s *Server) handleGetFinding(w http.ResponseWriter, r *http.Request) {
	findingID := chi.URLParam(r, "findingID")
	finding, err := s.app.Scan.Finding(r.Context(), findingID)
	if err != nil {
		switch {
		case errors.Is(err, scan.ErrInvalidFindingID):
			writeError(w, r, http.StatusBadRequest, err.Error())
		case errors.Is(err, pgx.ErrNoRows):
			writeError(w, r, http.StatusNotFound, "漏洞不存在")
		default:
			s.log.Error("查询漏洞详情失败", zap.String("finding", findingID), zap.Error(err))
			writeError(w, r, http.StatusInternalServerError, "查询漏洞详情失败")
		}
		return
	}
	writeJSON(w, http.StatusOK, finding)
}

// handleFindingsStats 返回发现聚合；不传 task_id 时统计全量。
func (s *Server) handleFindingsStats(w http.ResponseWriter, r *http.Request) {
	taskID := strings.TrimSpace(r.URL.Query().Get("task_id"))
	stats, err := s.app.Scan.FindingsStats(r.Context(), taskID)
	if err != nil {
		if errors.Is(err, scan.ErrInvalidFindingID) {
			writeError(w, r, http.StatusBadRequest, "task_id 必须为 UUID")
			return
		}
		s.log.Error("查询发现聚合失败", zap.String("task", taskID), zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "查询发现聚合失败")
		return
	}
	writeJSON(w, http.StatusOK, stats)
}
