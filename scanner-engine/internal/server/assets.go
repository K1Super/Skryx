package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"

	"skryx/scanner/internal/auth"
	"skryx/scanner/internal/offense"
)

type createAssetRequest struct {
	Kind        string   `json:"kind"`
	Value       string   `json:"value"`
	Environment string   `json:"environment"`
	Tags        []string `json:"tags"`
}

type createAuthorizationRequest struct {
	AssetID      string                 `json:"asset_id"`
	Scope        map[string]interface{} `json:"scope"`
	AllowedCIDRs []string               `json:"allowed_cidrs"`
	NotBefore    string                 `json:"not_before"`
	NotAfter     string                 `json:"not_after"`
	DocumentRef  string                 `json:"document_ref"`
}

func (s *Server) handleListAssets(w http.ResponseWriter, r *http.Request) {
	page := queryInt(r, "page", 1)
	pageSize := queryInt(r, "pageSize", 20)
	items, total, page, pageSize, err := s.app.Offense.ListAssets(r.Context(), page, pageSize)
	if err != nil {
		s.log.Error("查询资产失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "读取资产失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"data": items, "total": total, "page": page, "pageSize": pageSize,
	})
}

func (s *Server) handleCreateAsset(w http.ResponseWriter, r *http.Request) {
	var req createAssetRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求体不合法")
		return
	}
	asset, err := s.app.Offense.CreateAsset(r.Context(), req.Kind, req.Value, req.Environment, req.Tags)
	if err != nil {
		if errors.Is(err, offense.ErrInvalidAsset) {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		s.log.Error("创建资产失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "创建资产失败")
		return
	}
	s.auth.RecordAudit(r.Context(), "asset.create", "asset", asset.ID, map[string]interface{}{
		"kind": asset.Kind, "value": asset.Value, "remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusCreated, asset)
}

func (s *Server) handleListAuthorizations(w http.ResponseWriter, r *http.Request) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	page := queryInt(r, "page", 1)
	pageSize := queryInt(r, "pageSize", 20)
	items, total, page, pageSize, err := s.app.Offense.ListAuthorizations(r.Context(), status, page, pageSize)
	if err != nil {
		if errors.Is(err, offense.ErrInvalidAuthorization) {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		s.log.Error("查询授权失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "读取授权失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"data": items, "total": total, "page": page, "pageSize": pageSize,
	})
}

func (s *Server) handleCreateAuthorization(w http.ResponseWriter, r *http.Request) {
	var req createAuthorizationRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求体不合法")
		return
	}
	var err error
	var notBefore time.Time
	if strings.TrimSpace(req.NotBefore) != "" {
		notBefore, err = parseRFC3339(req.NotBefore)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "not_before 必须为 RFC3339 时间")
			return
		}
	}
	notAfter, err := parseRFC3339(req.NotAfter)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "not_after 必须为 RFC3339 时间")
		return
	}
	approvedBy := auth.Actor(r.Context())
	if approvedBy == "" {
		writeError(w, r, http.StatusUnauthorized, "未登录或会话已过期")
		return
	}
	authz, err := s.app.Offense.CreateAuthorization(r.Context(), offense.AuthorizationInput{
		AssetID:      req.AssetID,
		Scope:        req.Scope,
		AllowedCIDRs: req.AllowedCIDRs,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		ApprovedBy:   approvedBy,
		DocumentRef:  req.DocumentRef,
	})
	if err != nil {
		if errors.Is(err, offense.ErrInvalidAuthorization) {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		s.log.Error("创建授权失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "创建授权失败")
		return
	}
	s.auth.RecordAudit(r.Context(), "authorization.create", "authorization", authz.ID, map[string]interface{}{
		"asset_id": authz.AssetID, "document_ref": authz.DocumentRef, "remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusCreated, authz)
}

func (s *Server) handleRevokeAuthorization(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "authzID")
	if err := s.app.Offense.RevokeAuthorization(r.Context(), id); err != nil {
		switch {
		case errors.Is(err, offense.ErrAuthorizationNotFound):
			writeError(w, r, http.StatusNotFound, err.Error())
		case errors.Is(err, offense.ErrAuthorizationInactive):
			writeError(w, r, http.StatusConflict, err.Error())
		default:
			s.log.Error("吊销授权失败", zap.Error(err))
			writeError(w, r, http.StatusInternalServerError, "吊销授权失败")
		}
		return
	}
	s.auth.RecordAudit(r.Context(), "authorization.revoke", "authorization", id, map[string]interface{}{
		"remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func decodeJSON(r *http.Request, target interface{}) error {
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}

func parseRFC3339(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, errors.New("empty time")
	}
	return time.Parse(time.RFC3339, value)
}

func queryInt(r *http.Request, key string, fallback int) int {
	value := strings.TrimSpace(r.URL.Query().Get(key))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}
