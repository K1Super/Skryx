package server

import (
	"net/http"

	"go.uber.org/zap"
)

type killSwitchRequest struct {
	Enabled bool `json:"enabled"`
}

func (s *Server) handleGetKillSwitch(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"enabled": s.app.Scan.KillSwitchEnabled()})
}

func (s *Server) handleSetKillSwitch(w http.ResponseWriter, r *http.Request) {
	var req killSwitchRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求体不合法")
		return
	}
	result, err := s.app.Scan.SetKillSwitch(r.Context(), req.Enabled)
	if err != nil {
		s.log.Error("切换 Kill Switch 失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "切换 Kill Switch 失败")
		return
	}
	s.auth.RecordAudit(r.Context(), "system.kill_switch", "system", "kill-switch", map[string]interface{}{
		"enabled": req.Enabled, "remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusOK, result)
}
