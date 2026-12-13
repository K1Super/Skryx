package auth

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"go.uber.org/zap"
)

const actorContextKey contextKey = "skryx-auth-actor"

type contextKey string

// publicPaths 是不需要会话即可访问的端点：健康检查与登录前状态查询。
var publicPaths = map[string]struct{}{
	"/health":          {},
	"/health/live":     {},
	"/api/auth/status": {},
	"/api/auth/setup":  {},
	"/api/auth/login":  {},
}

// Middleware 由外到内依此执行 Host 校验、跨站来源校验、会话校验与写操作审计。
// 审计放在会话校验之后，未认证的写请求不会产生审计入库，避免被外部放大写入。
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return m.hostGuard(m.originGuard(m.authGuard(m.auditGuard(next))))
}

func (m *Manager) hostGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := normalizeHost(r.Host)
		if host != "" {
			if _, ok := m.allowedHosts[host]; !ok {
				writeAuthError(w, http.StatusForbidden, "请求 Host 不在允许范围内")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// originGuard 对写操作校验 Origin。浏览器跨站请求会携带 Origin；
// 非浏览器客户端不携带 Origin，由会话 Cookie 的 SameSite=Strict 与 Host 校验共同防护。
func (m *Manager) originGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isSafeMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}
		origin := normalizeOrigin(r.Header.Get("Origin"))
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}
		if _, ok := m.allowedOrigins[origin]; ok {
			next.ServeHTTP(w, r)
			return
		}
		if sameOrigin(origin, r) {
			next.ServeHTTP(w, r)
			return
		}
		writeAuthError(w, http.StatusForbidden, "请求来源不在允许范围内")
	})
}

// auditGuard 为写操作记录审计。请求体不落库，避免口令、扫描目标等敏感内容进入审计表。
func (m *Manager) auditGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isSafeMethod(r.Method) || strings.HasPrefix(r.URL.Path, "/api/auth/") {
			next.ServeHTTP(w, r)
			return
		}
		recorder := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(recorder, r)

		status := recorder.status
		if status == 0 {
			status = http.StatusOK
		}
		actor, _ := r.Context().Value(actorContextKey).(string)
		meta := requestMeta(r)
		m.audit(r.Context(), auditEntry{
			Actor: actor, Event: "api_write", Method: r.Method, Path: r.URL.Path,
			Status: status, RemoteAddr: meta.RemoteAddr, UserAgent: meta.UserAgent,
		})
	})
}

func (m *Manager) authGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := publicPaths[r.URL.Path]; ok {
			next.ServeHTTP(w, r)
			return
		}
		_, username, _, err := m.authenticate(r.Context(), r)
		if err != nil {
			if errors.Is(err, ErrUnauthenticated) {
				if sessionToken(r) != "" {
					m.ClearSessionCookie(w)
				}
				writeAuthError(w, http.StatusUnauthorized, ErrUnauthenticated.Error())
				return
			}
			if m.log != nil {
				m.log.Error("校验管理台会话失败", zap.Error(err))
			}
			writeAuthError(w, http.StatusInternalServerError, "认证服务暂时不可用")
			return
		}
		ctx := context.WithValue(r.Context(), actorContextKey, username)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func isSafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func sameOrigin(origin string, r *http.Request) bool {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return false
	}
	scheme := "http"
	if isHTTPS(r) {
		scheme = "https"
	}
	return normalizeOrigin(scheme+"://"+r.Host) == normalizeOrigin(origin)
}

func writeAuthError(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": detail})
}

// statusRecorder 记录响应状态码，并把可选接口透传给底层 ResponseWriter，
// 避免影响代理类接口的流式响应与连接接管。
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (w *statusRecorder) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusRecorder) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(body)
}

func (w *statusRecorder) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *statusRecorder) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("底层连接不支持接管")
	}
	if w.status == 0 {
		w.status = http.StatusSwitchingProtocols
	}
	return hijacker.Hijack()
}
