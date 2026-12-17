package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"skryx/scanner/internal/loop"
	"skryx/scanner/models"
)

type loopProposalRequest struct {
	FindingID string `json:"finding_id"`
	SiteID    string `json:"site_id"`
	Title     string `json:"title"`
}

// handleListLoopProposals 分页列出闭环提案，支持状态与站点筛选。
func (s *Server) handleListLoopProposals(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	items, total, page, pageSize, err := s.app.Loop.List(r.Context(),
		values.Get("status"), strings.TrimSpace(values.Get("site_id")),
		parseIntQuery(values.Get("page"), 1), parseIntQuery(values.Get("page_size"), 20))
	if err != nil {
		s.writeLoopError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"data": items, "total": total, "page": page, "pageSize": pageSize,
	})
}

// handleCreateLoopProposal 从发现生成规则提案草案并立即编译。
func (s *Server) handleCreateLoopProposal(w http.ResponseWriter, r *http.Request) {
	var req loopProposalRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求体不合法")
		return
	}
	proposal, err := s.app.Loop.Create(r.Context(), loop.CreateInput{
		FindingID: req.FindingID, SiteID: req.SiteID, Title: req.Title,
	})
	if err != nil {
		s.writeLoopError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "shield.proposal.create", "loop_proposal", proposal.ID, map[string]interface{}{
		"finding_id": proposal.FindingID, "site_id": proposal.SiteID,
		"strategy": proposal.Strategy, "rule_id": proposal.RuleID,
		"status": proposal.Status, "remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusCreated, proposal)
}

// handleGetLoopProposal 读取单个提案与最近诊断。
func (s *Server) handleGetLoopProposal(w http.ResponseWriter, r *http.Request) {
	proposal, err := s.app.Loop.Get(r.Context(), chi.URLParam(r, "proposalID"))
	if err != nil {
		s.writeLoopError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, proposal)
}

// handleCompileLoopProposal 重新执行编译诊断。
func (s *Server) handleCompileLoopProposal(w http.ResponseWriter, r *http.Request) {
	proposalID := chi.URLParam(r, "proposalID")
	proposal, err := s.app.Loop.Compile(r.Context(), proposalID)
	result := "failed"
	if err == nil {
		result = "compiled"
	}
	s.auth.RecordAudit(r.Context(), "shield.proposal.compile", "loop_proposal", proposalID, map[string]interface{}{
		"result": result, "remote_addr": r.RemoteAddr,
	})
	if err != nil {
		s.writeLoopError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, proposal)
}

// handleRejectLoopProposal 驳回提案并记录原因。
func (s *Server) handleRejectLoopProposal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求体不合法")
		return
	}
	proposalID := chi.URLParam(r, "proposalID")
	proposal, err := s.app.Loop.Reject(r.Context(), proposalID, req.Reason)
	if err != nil {
		s.writeLoopError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "shield.proposal.reject", "loop_proposal", proposalID, map[string]interface{}{
		"reason": strings.TrimSpace(req.Reason), "remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusOK, proposal)
}

// handleDeployLoopProposal 把编译通过的提案部署到观测态。
func (s *Server) handleDeployLoopProposal(w http.ResponseWriter, r *http.Request) {
	proposalID := chi.URLParam(r, "proposalID")
	proposal, err := s.app.Loop.Deploy(r.Context(), proposalID)
	if err != nil {
		s.writeLoopError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "shield.proposal.deploy", "loop_proposal", proposalID, map[string]interface{}{
		"rule_id": proposal.RuleID, "status": proposal.Status, "remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusOK, proposal)
}

// handlePromoteLoopProposal 在连续两次回放通过后晋级阻断态。
func (s *Server) handlePromoteLoopProposal(w http.ResponseWriter, r *http.Request) {
	proposalID := chi.URLParam(r, "proposalID")
	proposal, err := s.app.Loop.Promote(r.Context(), proposalID)
	if err != nil {
		s.writeLoopError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "shield.proposal.promote", "loop_proposal", proposalID, map[string]interface{}{
		"rule_id": proposal.RuleID, "status": proposal.Status, "remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusOK, proposal)
}

// handleRetireLoopProposal 回滚已部署提案。
func (s *Server) handleRetireLoopProposal(w http.ResponseWriter, r *http.Request) {
	proposalID := chi.URLParam(r, "proposalID")
	proposal, err := s.app.Loop.Retire(r.Context(), proposalID)
	if err != nil {
		s.writeLoopError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "shield.proposal.retire", "loop_proposal", proposalID, map[string]interface{}{
		"rule_id": proposal.RuleID, "status": proposal.Status, "remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusOK, proposal)
}

// handleReplayLoopProposal 对提案执行回放验证并返回判定结果。
func (s *Server) handleReplayLoopProposal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ConfirmUnsafe bool `json:"confirm_unsafe"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求体不合法")
		return
	}
	proposalID := chi.URLParam(r, "proposalID")
	run, err := s.app.Loop.Replay(r.Context(), proposalID, loop.ReplayOptions{ConfirmUnsafe: req.ConfirmUnsafe})
	if err != nil {
		s.writeLoopError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "shield.proposal.replay", "loop_proposal", proposalID, map[string]interface{}{
		"run_id": run.ID, "status": run.Status, "attack_total": run.AttackTotal,
		"attack_blocked": run.AttackBlocked, "business_total": run.BusinessTotal,
		"business_blocked": run.BusinessBlocked, "remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusOK, run)
}

// handleListLoopReplays 返回提案的回放历史。
func (s *Server) handleListLoopReplays(w http.ResponseWriter, r *http.Request) {
	items, err := s.app.Loop.ListReplayRuns(r.Context(), chi.URLParam(r, "proposalID"),
		parseIntQuery(r.URL.Query().Get("limit"), 20))
	if err != nil {
		s.writeLoopError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"data": items})
}

// handleGetLoopReplay 读取单条回放记录。
func (s *Server) handleGetLoopReplay(w http.ResponseWriter, r *http.Request) {
	run, err := s.app.Loop.GetReplayRun(r.Context(), chi.URLParam(r, "replayID"))
	if err != nil {
		s.writeLoopError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, run)
}

// handleReplaySampleStats 返回站点回放样本计数与门槛。
func (s *Server) handleReplaySampleStats(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	attack, business, err := s.app.Loop.CountSamples(r.Context(), chi.URLParam(r, "siteID"),
		strings.TrimSpace(values.Get("cwe")))
	if err != nil {
		s.writeLoopError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"attack": attack, "business": business,
		"min_attack": loop.MinAttackSamples, "min_business": loop.MinBusinessSamples,
	})
}

// handleImportReplaySamples 批量导入回放样本。
func (s *Server) handleImportReplaySamples(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Samples []models.LoopReplaySample `json:"samples"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求体不合法")
		return
	}
	siteID := chi.URLParam(r, "siteID")
	inserted, err := s.app.Loop.ImportSamples(r.Context(), siteID, req.Samples)
	if err != nil {
		s.writeLoopError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "shield.replay.samples_import", "shield_site", siteID, map[string]interface{}{
		"received": len(req.Samples), "inserted": inserted, "source": "manual", "remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusCreated, map[string]interface{}{"inserted": inserted})
}

// handleImportReplaySamplesFromEvents 从最近通过事件补充业务样本。
func (s *Server) handleImportReplaySamplesFromEvents(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Limit int `json:"limit"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求体不合法")
		return
	}
	siteID := chi.URLParam(r, "siteID")
	inserted, err := s.app.Loop.ImportBusinessSamplesFromEvents(r.Context(), siteID, req.Limit)
	if err != nil {
		s.writeLoopError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "shield.replay.samples_import", "shield_site", siteID, map[string]interface{}{
		"inserted": inserted, "source": "events", "remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusCreated, map[string]interface{}{"inserted": inserted})
}

// handleLoopStats 返回闭环覆盖率报表。
func (s *Server) handleLoopStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.app.Loop.Stats(r.Context(), parseIntQuery(r.URL.Query().Get("days"), 30))
	if err != nil {
		s.writeLoopError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) writeLoopError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, loop.ErrInvalid):
		writeError(w, r, http.StatusBadRequest, err.Error())
	case errors.Is(err, loop.ErrUnsupportedCWE), errors.Is(err, loop.ErrCompileFailed),
		errors.Is(err, loop.ErrReplayNotReady):
		writeError(w, r, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, loop.ErrConflict):
		writeError(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, loop.ErrNotFound), errors.Is(err, pgx.ErrNoRows):
		writeError(w, r, http.StatusNotFound, "闭环提案或关联资源不存在")
	default:
		s.log.Error("闭环提案操作失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "闭环提案操作失败")
	}
}
