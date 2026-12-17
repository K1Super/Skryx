package server

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"skryx/scanner/internal/approval"
	"skryx/scanner/internal/auth"
	"skryx/scanner/internal/evidence"
	"skryx/scanner/internal/exploit"
	"skryx/scanner/internal/verify"
)

type runExploitRequest struct {
	ApprovalID string                 `json:"approval_id"`
	Module     string                 `json:"module"`
	Capability string                 `json:"capability"`
	Params     map[string]interface{} `json:"params"`
}

// handleRunExploit 在审批放行后执行一次受控利用；拒绝与执行都写入审计。
func (s *Server) handleRunExploit(w http.ResponseWriter, r *http.Request) {
	findingID := chi.URLParam(r, "findingID")
	if s.app.Scan.KillSwitchEnabled() {
		writeErrorCode(w, r, http.StatusServiceUnavailable, errCodeKillSwitch, "Kill Switch 已开启，禁止受控利用")
		return
	}
	var req runExploitRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求体不合法")
		return
	}
	run, err := s.app.Exploit.Run(r.Context(), exploit.RunInput{
		FindingID:  findingID,
		ApprovalID: req.ApprovalID,
		Module:     req.Module,
		Capability: req.Capability,
		Params:     req.Params,
	})
	if err != nil {
		s.auth.RecordAudit(r.Context(), "finding.exploit", "finding", findingID, map[string]interface{}{
			"result": "rejected", "reason": err.Error(), "module": req.Module, "remote_addr": r.RemoteAddr,
		})
		s.writeExploitError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "finding.exploit", "finding", findingID, map[string]interface{}{
		"result": run.Status, "run_id": run.ID, "module": run.Module, "capability": run.Capability,
		"remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) handleListExploitRuns(w http.ResponseWriter, r *http.Request) {
	findingID := chi.URLParam(r, "findingID")
	items, err := s.app.Exploit.Runs(r.Context(), findingID, parseIntQuery(r.URL.Query().Get("limit"), 20))
	if err != nil {
		if errors.Is(err, exploit.ErrInvalidRun) {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		s.log.Error("查询利用历史失败", zap.String("finding", findingID), zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "查询利用历史失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"data": items})
}

func (s *Server) handleGetExploitRun(w http.ResponseWriter, r *http.Request) {
	run, err := s.app.Exploit.Get(r.Context(), chi.URLParam(r, "runID"))
	if err != nil {
		if errors.Is(err, exploit.ErrInvalidRun) {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "利用运行不存在")
			return
		}
		s.log.Error("查询利用运行失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "查询利用运行失败")
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) writeExploitError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, exploit.ErrApprovalRequired), errors.Is(err, exploit.ErrApprovalMismatch):
		writeError(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, exploit.ErrModuleUnsupported), errors.Is(err, exploit.ErrBlocked):
		writeError(w, r, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, exploit.ErrInvalidRun):
		writeError(w, r, http.StatusBadRequest, err.Error())
	case errors.Is(err, pgx.ErrNoRows):
		writeError(w, r, http.StatusNotFound, "漏洞不存在")
	default:
		s.log.Error("受控利用失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "受控利用失败")
	}
}

type createApprovalRequest struct {
	SubjectType string                 `json:"subject_type"`
	SubjectID   string                 `json:"subject_id"`
	Action      string                 `json:"action"`
	Capability  string                 `json:"capability"`
	Module      string                 `json:"module"`
	Params      map[string]interface{} `json:"params"`
	Limits      map[string]interface{} `json:"limits"`
	TTLSeconds  int                    `json:"ttl_seconds"`
}

// handleVerifyFinding 触发一次非破坏性验证；Kill Switch 开启时禁止主动动作。
func (s *Server) handleVerifyFinding(w http.ResponseWriter, r *http.Request) {
	if s.app.Scan.KillSwitchEnabled() {
		writeErrorCode(w, r, http.StatusServiceUnavailable, errCodeKillSwitch, "Kill Switch 已开启，禁止主动验证")
		return
	}
	findingID := chi.URLParam(r, "findingID")
	record, err := s.app.Verify.Verify(r.Context(), findingID)
	if err != nil {
		s.writeVerifyError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "finding.verify", "finding", findingID, map[string]interface{}{
		"verification_id": record.ID, "class": record.Class, "status": record.Status,
		"remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusOK, record)
}

func (s *Server) handleListVerifications(w http.ResponseWriter, r *http.Request) {
	findingID := chi.URLParam(r, "findingID")
	items, err := s.app.Verify.Verifications(r.Context(), findingID, parseIntQuery(r.URL.Query().Get("limit"), 20))
	if err != nil {
		if errors.Is(err, verify.ErrInvalidTarget) {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		s.log.Error("查询验证历史失败", zap.String("finding", findingID), zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "查询验证历史失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"data": items})
}

func (s *Server) handleCreateApproval(w http.ResponseWriter, r *http.Request) {
	var req createApprovalRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求体不合法")
		return
	}
	request := approval.Request{
		SubjectType: req.SubjectType,
		SubjectID:   req.SubjectID,
		Action:      req.Action,
		Capability:  req.Capability,
		Module:      req.Module,
		Params:      req.Params,
		Limits:      req.Limits,
		TTL:         time.Duration(req.TTLSeconds) * time.Second,
	}
	record, err := s.app.Approvals.Create(r.Context(), request)
	if err != nil {
		if errors.Is(err, approval.ErrInvalid) {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		s.log.Error("创建审批失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "创建审批失败")
		return
	}
	s.auth.RecordAudit(r.Context(), "approval.create", "approval", record.ID, map[string]interface{}{
		"subject_type": record.SubjectType, "subject_id": record.SubjectID,
		"action": record.Action, "capability": req.Capability, "remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusCreated, record)
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	page := parseIntQuery(r.URL.Query().Get("page"), 1)
	pageSize := parseIntQuery(r.URL.Query().Get("page_size"), 20)
	items, total, page, pageSize, err := s.app.Approvals.List(r.Context(), status, page, pageSize)
	if err != nil {
		if errors.Is(err, approval.ErrInvalid) {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		s.log.Error("查询审批失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "查询审批失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"data": items, "total": total, "page": page, "pageSize": pageSize,
	})
}

func (s *Server) handleApproveApproval(w http.ResponseWriter, r *http.Request) {
	approvalID := chi.URLParam(r, "approvalID")
	actor := auth.Actor(r.Context())
	record, err := s.app.Approvals.Approve(r.Context(), approvalID, actor)
	if err != nil {
		s.writeApprovalError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "approval.approve", "approval", approvalID, map[string]interface{}{
		"remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusOK, record)
}

func (s *Server) handleRevokeApproval(w http.ResponseWriter, r *http.Request) {
	approvalID := chi.URLParam(r, "approvalID")
	if err := s.app.Approvals.Revoke(r.Context(), approvalID); err != nil {
		s.writeApprovalError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "approval.revoke", "approval", approvalID, map[string]interface{}{
		"remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *Server) handleGetEvidence(w http.ResponseWriter, r *http.Request) {
	ref, err := s.app.Evidence.Get(r.Context(), chi.URLParam(r, "evidenceID"))
	if err != nil {
		s.writeEvidenceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"data": ref})
}

// handleEvidenceContent 受控下载：需要管理员会话，下载行为写入审计。
func (s *Server) handleEvidenceContent(w http.ResponseWriter, r *http.Request) {
	evidID := chi.URLParam(r, "evidenceID")
	data, ref, err := s.app.Evidence.Read(r.Context(), evidID)
	if err != nil {
		s.writeEvidenceError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "evidence.download", "evidence", ref.ID, map[string]interface{}{
		"owner_type": ref.OwnerType, "owner_id": ref.OwnerID, "size_bytes": ref.SizeBytes,
		"remote_addr": r.RemoteAddr,
	})
	w.Header().Set("Content-Type", ref.MediaType)
	w.Header().Set("Content-Disposition", "attachment; filename="+evidenceFilename(ref.ID, ref.MediaType))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleListOASTInteractions(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	findingID := values.Get("finding_id")
	if findingID != "" {
		if _, err := uuid.Parse(findingID); err != nil {
			writeError(w, r, http.StatusBadRequest, "finding_id 必须为 UUID")
			return
		}
	}
	var before time.Time
	if raw := values.Get("before"); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "before 必须为 RFC3339 时间")
			return
		}
		before = parsed
	}
	beforeID := values.Get("before_id")
	if beforeID != "" {
		if _, err := uuid.Parse(beforeID); err != nil {
			writeError(w, r, http.StatusBadRequest, "before_id 必须为 UUID")
			return
		}
	}
	items, err := s.app.OAST.Interactions(r.Context(), values.Get("token"), findingID,
		parseIntQuery(values.Get("limit"), 20), before, beforeID)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	payload := map[string]interface{}{"data": items, "next": nil}
	if len(items) > 0 && len(items) == parseIntQuery(values.Get("limit"), 20) {
		last := items[len(items)-1]
		payload["next"] = map[string]string{
			"before": last.ReceivedAt.Format(time.RFC3339Nano), "before_id": last.ID,
		}
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) writeVerifyError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, verify.ErrUnsupported):
		writeError(w, r, http.StatusUnprocessableEntity, verify.ErrUnsupported.Error())
	case errors.Is(err, verify.ErrInvalidTarget):
		writeError(w, r, http.StatusBadRequest, err.Error())
	case errors.Is(err, verify.ErrInProgress):
		writeError(w, r, http.StatusConflict, verify.ErrInProgress.Error())
	case errors.Is(err, verify.ErrFindingClosed):
		writeError(w, r, http.StatusConflict, verify.ErrFindingClosed.Error())
	case errors.Is(err, pgx.ErrNoRows):
		writeError(w, r, http.StatusNotFound, "漏洞不存在")
	default:
		s.log.Error("执行验证失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "执行验证失败")
	}
}

func (s *Server) writeApprovalError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, approval.ErrNotFound):
		writeError(w, r, http.StatusNotFound, err.Error())
	case errors.Is(err, approval.ErrInvalid):
		writeError(w, r, http.StatusBadRequest, err.Error())
	case errors.Is(err, approval.ErrNotPending), errors.Is(err, approval.ErrNotApproved), errors.Is(err, approval.ErrScopeMismatch):
		writeError(w, r, http.StatusConflict, err.Error())
	default:
		s.log.Error("审批操作失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "审批操作失败")
	}
}

func (s *Server) writeEvidenceError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, evidence.ErrRefNotFound), errors.Is(err, evidence.ErrBlobNotFound):
		writeError(w, r, http.StatusNotFound, err.Error())
	case errors.Is(err, evidence.ErrPinned):
		writeError(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, evidence.ErrIntegrity):
		s.log.Error("证据完整性校验失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "证据完整性校验失败")
	default:
		s.log.Error("读取证据失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "读取证据失败")
	}
}

func evidenceFilename(id, mediaType string) string {
	extension := ".bin"
	switch mediaType {
	case "application/json":
		extension = ".json"
	case "application/pdf":
		extension = ".pdf"
	case "application/xml", "text/xml":
		extension = ".xml"
	case "image/png":
		extension = ".png"
	case "image/jpeg":
		extension = ".jpg"
	case "text/csv":
		extension = ".csv"
	case "text/html":
		extension = ".html"
	case "text/plain":
		extension = ".txt"
	}
	return "evidence-" + id + extension
}
