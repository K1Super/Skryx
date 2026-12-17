package server

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"skryx/scanner/internal/replay"
)

type createReplayRequest struct {
	AuthzID string            `json:"authz_id"`
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
}

// handleCreateReplay 执行一次只读重放；Kill Switch 开启时拒绝主动动作，拒绝与执行都写入审计。
func (s *Server) handleCreateReplay(w http.ResponseWriter, r *http.Request) {
	if s.app.Scan.KillSwitchEnabled() {
		writeErrorCode(w, r, http.StatusServiceUnavailable, errCodeKillSwitch, "Kill Switch 已开启，禁止请求重放")
		return
	}
	var req createReplayRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求体不合法")
		return
	}
	run, err := s.app.Replay.Run(r.Context(), replay.Input{
		AuthzID: req.AuthzID,
		Method:  req.Method,
		URL:     req.URL,
		Headers: req.Headers,
	})
	if err != nil {
		s.auth.RecordAudit(r.Context(), "replay.create", "replay", "", map[string]interface{}{
			"result": "rejected", "reason": err.Error(), "method": req.Method,
			"url": req.URL, "authz_id": req.AuthzID, "remote_addr": r.RemoteAddr,
		})
		s.writeReplayError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "replay.create", "replay", run.ID, map[string]interface{}{
		"authz_id": run.AuthzID, "method": run.Method, "url": run.URL,
		"status_code": run.StatusCode, "remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusCreated, run)
}

func (s *Server) handleListReplays(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	items, total, page, pageSize, err := s.app.Replay.List(r.Context(), values.Get("authz_id"),
		parseIntQuery(values.Get("page"), 1), parseIntQuery(values.Get("page_size"), 20))
	if err != nil {
		if errors.Is(err, replay.ErrInvalidRequest) {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		s.log.Error("查询重放历史失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "查询重放历史失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"data": items, "total": total, "page": page, "pageSize": pageSize,
	})
}

func (s *Server) handleGetReplay(w http.ResponseWriter, r *http.Request) {
	run, err := s.app.Replay.Get(r.Context(), chi.URLParam(r, "replayID"))
	if err != nil {
		s.writeReplayError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) writeReplayError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, replay.ErrMethodNotAllowed), errors.Is(err, replay.ErrInvalidRequest):
		writeError(w, r, http.StatusBadRequest, err.Error())
	case errors.Is(err, replay.ErrTargetDenied):
		writeErrorCode(w, r, http.StatusForbidden, errCodeTargetNotAuthorized, err.Error())
	case errors.Is(err, pgx.ErrNoRows):
		writeError(w, r, http.StatusNotFound, "重放记录不存在")
	default:
		s.log.Error("请求重放失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "请求重放失败")
	}
}
