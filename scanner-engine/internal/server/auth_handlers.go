package server

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"

	"go.uber.org/zap"

	"skryx/scanner/internal/auth"
)

const maxAuthBodyBytes = 4 << 10

type credentialsRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type passwordChangeRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	status, err := s.auth.Status(r.Context(), r)
	if err != nil {
		s.log.Error("查询登录状态失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "认证服务暂时不可用")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, status)
}

// handleAuthSetup 仅在不存在管理员时可用，账户创建与首会话同时完成。
func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	var req credentialsRequest
	if err := decodeAuthJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求格式无效")
		return
	}
	if strings.TrimSpace(req.Username) == "" || req.Password == "" {
		writeError(w, r, http.StatusBadRequest, "用户名和密码不能为空")
		return
	}

	token, err := s.auth.Setup(r.Context(), req.Username, req.Password, authMeta(r))
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrAlreadyInitialized):
			writeError(w, r, http.StatusConflict, auth.ErrAlreadyInitialized.Error())
		case errors.Is(err, auth.ErrInvalidUsername), errors.Is(err, auth.ErrWeakPassword):
			writeError(w, r, http.StatusBadRequest, err.Error())
		default:
			s.log.Error("初始化管理员失败", zap.Error(err))
			writeError(w, r, http.StatusInternalServerError, "初始化失败")
		}
		return
	}

	s.auth.SetSessionCookie(w, r, token)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"data": map[string]string{"username": strings.TrimSpace(req.Username)},
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var req credentialsRequest
	if err := decodeAuthJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求格式无效")
		return
	}
	if strings.TrimSpace(req.Username) == "" || req.Password == "" {
		writeError(w, r, http.StatusBadRequest, "用户名和密码不能为空")
		return
	}

	token, err := s.auth.Login(r.Context(), req.Username, req.Password, authMeta(r))
	if err != nil {
		var locked *auth.LockedError
		switch {
		case errors.As(err, &locked):
			retrySeconds := int(math.Ceil(locked.RetryAfter.Seconds()))
			if retrySeconds < 1 {
				retrySeconds = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(retrySeconds))
			writeError(w, r, http.StatusTooManyRequests, locked.Error())
		case errors.Is(err, auth.ErrInvalidCredentials):
			writeError(w, r, http.StatusUnauthorized, auth.ErrInvalidCredentials.Error())
		default:
			s.log.Error("管理员登录失败", zap.Error(err))
			writeError(w, r, http.StatusInternalServerError, "登录失败")
		}
		return
	}

	s.auth.SetSessionCookie(w, r, token)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"data": map[string]string{"username": strings.TrimSpace(req.Username)},
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if err := s.auth.Logout(r.Context(), r); err != nil {
		s.log.Error("退出登录失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "退出失败")
		return
	}
	s.auth.ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) handleAuthPassword(w http.ResponseWriter, r *http.Request) {
	var req passwordChangeRequest
	if err := decodeAuthJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "请求格式无效")
		return
	}
	if req.CurrentPassword == "" || req.NewPassword == "" {
		writeError(w, r, http.StatusBadRequest, "当前密码与新密码不能为空")
		return
	}

	err := s.auth.ChangePassword(r.Context(), r, req.CurrentPassword, req.NewPassword)
	if err != nil {
		var locked *auth.LockedError
		switch {
		case errors.As(err, &locked):
			retrySeconds := int(math.Ceil(locked.RetryAfter.Seconds()))
			if retrySeconds < 1 {
				retrySeconds = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(retrySeconds))
			writeError(w, r, http.StatusTooManyRequests, locked.Error())
		case errors.Is(err, auth.ErrCurrentPassword):
			writeError(w, r, http.StatusBadRequest, auth.ErrCurrentPassword.Error())
		case errors.Is(err, auth.ErrWeakPassword):
			writeError(w, r, http.StatusBadRequest, err.Error())
		case errors.Is(err, auth.ErrUnauthenticated):
			writeError(w, r, http.StatusUnauthorized, auth.ErrUnauthenticated.Error())
		default:
			s.log.Error("修改管理员密码失败", zap.Error(err))
			writeError(w, r, http.StatusInternalServerError, "修改失败")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func authMeta(r *http.Request) auth.RequestMeta {
	return auth.RequestMeta{RemoteAddr: r.RemoteAddr, UserAgent: r.UserAgent()}
}

func decodeAuthJSON(w http.ResponseWriter, r *http.Request, dest interface{}) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthBodyBytes)
	return json.NewDecoder(r.Body).Decode(dest)
}
