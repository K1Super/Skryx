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

	"github.com/go-chi/chi/v5/middleware"
	"go.uber.org/zap"
)

const actorContextKey contextKey = "skryx-auth-actor"

type contextKey string

// Actor 返回当前已认证请求的用户名；未认证时返回空字符串。
func Actor(ctx context.Context) string {
	actor, _ := ctx.Value(actorContextKey).(string)
	return actor
}

// publicPaths 是不需要会话即可访问的端点：健康检查、登录前状态查询与管理台静态资源。
var publicPaths = map[string]struct{}{
	"/health":          {},
	"/health/live":     {},
	"/api/auth/status": {},
	"/api/auth/setup":  {},
	"/api/auth/login":  {},
}

// isPublicPath 区分 API 与内嵌控制台静态资源。
// 静态资源本身不含业务数据，真正的数据访问仍由 /api 守卫。
func isPublicPath(path string) bool {
	if _, ok := publicPaths[path]; ok {
		return true
	}
	if path == "/api" || strings.HasPrefix(path, "/api/") ||
		path == "/sqlmap" || strings.HasPrefix(path, "/sqlmap/") ||
		path == "/health" || strings.HasPrefix(path, "/health/") {
		return false
	}
	return true
}

// Middleware 由外到内依此执行 Host 校验、跨站来源校验、会话校验与写操作审计。
// 审计放在会话校验之后，未认证的写请求不会产生审计入库，避免被外部放大写入。
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return m.hostGuard(m.originGuard(m.authGuard(m.auditGuard(next))))
}

func (m *Manager) hostGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := normalizeHost(r.Host)
		if host == "" {
			writeAuthError(w, r, http.StatusForbidden, "invalid_host", "请求缺少 Host")
			return
		}
		if _, ok := m.allowedHosts[host]; !ok {
			writeAuthError(w, r, http.StatusForbidden, "invalid_host", "请求 Host 不在允许范围内")
			return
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
		if m.sameOrigin(origin, r) {
			next.ServeHTTP(w, r)
			return
		}
		writeAuthError(w, r, http.StatusForbidden, "invalid_origin", "请求来源不在允许范围内")
	})
}

// auditGuard 为写操作记录审计。请求体不落库，避免口令、扫描目标等敏感内容进入审计表。
func (m *Manager) auditGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isSafeMethod(r.Method) || strings.HasPrefix(r.URL.Path, "/api/auth/") || isPublicPath(r.URL.Path) {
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
		if isPublicPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		_, username, _, err := m.authenticate(r.Context(), r)
		if err != nil {
			if errors.Is(err, ErrUnauthenticated) {
				if sessionToken(r) != "" {
					m.ClearSessionCookie(w)
				}
				writeAuthError(w, r, http.StatusUnauthorized, "unauthenticated", ErrUnauthenticated.Error())
				return
			}
			if m.log != nil {
				m.log.Error("校验管理台会话失败", zap.Error(err))
			}
			writeAuthError(w, r, http.StatusInternalServerError, "internal_error", "认证服务暂时不可用")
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

func (m *Manager) sameOrigin(origin string, r *http.Request) bool {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return false
	}
	scheme := "http"
	if m.isHTTPS(r) {
		scheme = "https"
	}
	return normalizeOrigin(scheme+"://"+r.Host) == normalizeOrigin(origin)
}

// writeAuthError 与 server 包共用同一错误信封，request_id 取自外层 chi RequestID 中间件。
func writeAuthError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]string{
			"code":       code,
			"message":    message,
			"request_id": middleware.GetReqID(r.Context()),
		},
	})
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
