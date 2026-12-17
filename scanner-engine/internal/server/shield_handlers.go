package server

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"skryx/scanner/internal/shield"
	"skryx/scanner/models"
)

type shieldSiteRequest struct {
	Name         string    `json:"name"`
	UpstreamURL  string    `json:"upstream_url"`
	TLSMode      string    `json:"tls_mode"`
	PolicyID     string    `json:"policy_id"`
	Mode         string    `json:"mode"`
	FailMode     string    `json:"fail_mode"`
	Enabled      *bool     `json:"enabled"`
	Hostnames    *[]string `json:"hostnames"`
	ConfirmBlock bool      `json:"confirm_block"`
}

type shieldPolicyRequest struct {
	Name               string   `json:"name"`
	ParanoiaLevel      int      `json:"paranoia_level"`
	InboundThreshold   int      `json:"inbound_threshold"`
	OutboundThreshold  int      `json:"outbound_threshold"`
	RequestBodyLimit   int64    `json:"request_body_limit"`
	ResponseBodyLimit  int64    `json:"response_body_limit"`
	RateLimitPerSecond int      `json:"rate_limit_per_second"`
	ResponseCheck      bool     `json:"response_check"`
	RuleExclusions     []string `json:"rule_exclusions"`
}

func (s *Server) handleListShieldSites(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	items, total, page, pageSize, err := s.app.Shield.Sites(r.Context(),
		parseIntQuery(values.Get("page"), 1), parseIntQuery(values.Get("page_size"), 20))
	if err != nil {
		s.log.Error("查询防护站点失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "查询防护站点失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"data": items, "total": total, "page": page, "pageSize": pageSize,
	})
}

func (s *Server) handleCreateShieldSite(w http.ResponseWriter, r *http.Request) {
	var req shieldSiteRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求体不合法")
		return
	}
	site, err := s.app.Shield.CreateSite(r.Context(), shield.SiteInput{
		Name:         req.Name,
		UpstreamURL:  req.UpstreamURL,
		TLSMode:      req.TLSMode,
		PolicyID:     req.PolicyID,
		Mode:         req.Mode,
		FailMode:     req.FailMode,
		Enabled:      req.Enabled,
		Hostnames:    req.Hostnames,
		ConfirmBlock: req.ConfirmBlock,
	})
	if err != nil {
		s.writeShieldError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "shield.site.create", "shield_site", site.ID, map[string]interface{}{
		"name": site.Name, "upstream_url": site.UpstreamURL, "mode": site.Mode,
		"hostnames": hostnameList(site.Hostnames), "remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusCreated, site)
}

func (s *Server) handleGetShieldSite(w http.ResponseWriter, r *http.Request) {
	site, err := s.app.Shield.Site(r.Context(), chi.URLParam(r, "siteID"))
	if err != nil {
		s.writeShieldError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, site)
}

func (s *Server) handleUpdateShieldSite(w http.ResponseWriter, r *http.Request) {
	var req shieldSiteRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求体不合法")
		return
	}
	siteID := chi.URLParam(r, "siteID")
	site, err := s.app.Shield.UpdateSite(r.Context(), siteID, shield.SiteInput{
		Name:         req.Name,
		UpstreamURL:  req.UpstreamURL,
		TLSMode:      req.TLSMode,
		PolicyID:     req.PolicyID,
		Mode:         req.Mode,
		FailMode:     req.FailMode,
		Enabled:      req.Enabled,
		Hostnames:    req.Hostnames,
		ConfirmBlock: req.ConfirmBlock,
	})
	if err != nil {
		s.writeShieldError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "shield.site.update", "shield_site", siteID, map[string]interface{}{
		"mode": site.Mode, "enabled": site.Enabled, "upstream_url": site.UpstreamURL,
		"hostnames": hostnameList(site.Hostnames), "remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusOK, site)
}

func (s *Server) handleDeleteShieldSite(w http.ResponseWriter, r *http.Request) {
	siteID := chi.URLParam(r, "siteID")
	if err := s.app.Shield.DeleteSite(r.Context(), siteID); err != nil {
		s.writeShieldError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "shield.site.delete", "shield_site", siteID, map[string]interface{}{
		"remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "site_id": siteID})
}

func (s *Server) handleVerifyShieldHostname(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hostname string `json:"hostname"`
		Method   string `json:"method"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求体不合法")
		return
	}
	siteID := chi.URLParam(r, "siteID")
	record, err := s.app.Shield.VerifyHostname(r.Context(), siteID, req.Hostname, req.Method)
	result := "failed"
	if err == nil {
		result = "verified"
	}
	s.auth.RecordAudit(r.Context(), "shield.hostname.verify", "shield_site", siteID, map[string]interface{}{
		"hostname": req.Hostname, "method": req.Method, "result": result, "remote_addr": r.RemoteAddr,
	})
	if err != nil {
		s.writeShieldError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, record)
}

func (s *Server) handleListShieldPolicies(w http.ResponseWriter, r *http.Request) {
	items, err := s.app.Shield.Policies(r.Context())
	if err != nil {
		s.log.Error("查询防护策略失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "查询防护策略失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"data": items})
}

func (s *Server) handleCreateShieldPolicy(w http.ResponseWriter, r *http.Request) {
	var req shieldPolicyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求体不合法")
		return
	}
	policy, err := s.app.Shield.CreatePolicy(r.Context(), shield.PolicyInput{
		Name:               req.Name,
		ParanoiaLevel:      req.ParanoiaLevel,
		InboundThreshold:   req.InboundThreshold,
		OutboundThreshold:  req.OutboundThreshold,
		RequestBodyLimit:   req.RequestBodyLimit,
		ResponseBodyLimit:  req.ResponseBodyLimit,
		RateLimitPerSecond: req.RateLimitPerSecond,
		ResponseCheck:      req.ResponseCheck,
		RuleExclusions:     req.RuleExclusions,
	})
	if err != nil {
		s.writeShieldError(w, r, err)
		return
	}
	s.auth.RecordAudit(r.Context(), "shield.policy.create", "shield_policy", policy.ID, map[string]interface{}{
		"name": policy.Name, "paranoia_level": policy.ParanoiaLevel, "remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusCreated, policy)
}

func (s *Server) writeShieldError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, shield.ErrInvalid):
		writeError(w, r, http.StatusBadRequest, err.Error())
	case errors.Is(err, shield.ErrHostnameInUse):
		writeError(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, shield.ErrBlockRequiresConfirm), errors.Is(err, shield.ErrBlockNotReady):
		writeError(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, shield.ErrVerification):
		writeError(w, r, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, shield.ErrSiteNotFound), errors.Is(err, pgx.ErrNoRows):
		writeError(w, r, http.StatusNotFound, "防护站点不存在")
	default:
		s.log.Error("防护站点操作失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "防护站点操作失败")
	}
}

func (s *Server) handleListShieldEvents(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	siteID := strings.TrimSpace(values.Get("site_id"))
	if siteID != "" {
		if _, err := uuid.Parse(siteID); err != nil {
			writeError(w, r, http.StatusBadRequest, "site_id 必须为 UUID")
			return
		}
	}
	action := strings.ToLower(strings.TrimSpace(values.Get("action")))
	switch action {
	case "", "pass", "detected", "blocked", "rate_limited", "error":
	default:
		writeError(w, r, http.StatusBadRequest, "action 不合法")
		return
	}
	var before time.Time
	if raw := strings.TrimSpace(values.Get("before")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "before 必须为 RFC3339 时间")
			return
		}
		before = parsed
	}
	beforeID := strings.TrimSpace(values.Get("before_id"))
	if beforeID != "" {
		if _, err := uuid.Parse(beforeID); err != nil {
			writeError(w, r, http.StatusBadRequest, "before_id 必须为 UUID")
			return
		}
	}
	limit := parseIntQuery(values.Get("limit"), 50)
	if limit > 200 {
		limit = 200
	}
	items, err := s.app.ListShieldEvents(r.Context(), siteID, action, before, beforeID, limit)
	if err != nil {
		s.log.Error("查询防护事件失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "查询防护事件失败")
		return
	}
	payload := map[string]interface{}{"data": items, "next": nil}
	if len(items) > 0 && len(items) == limit {
		last := items[len(items)-1]
		payload["next"] = map[string]string{
			"before": last.OccurredAt.Format(time.RFC3339Nano), "before_id": last.ID,
		}
	}
	writeJSON(w, http.StatusOK, payload)
}

func hostnameList(hostnames []models.ShieldHostname) []string {
	names := make([]string, 0, len(hostnames))
	for _, hostname := range hostnames {
		names = append(names, hostname.Hostname)
	}
	return names
}
