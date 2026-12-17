package sqlmap

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
)

/**
 * proxy.go - HTTP 反向代理
 *
 * 把前端发往 /api/sqlmap/proxy/<path> 的请求，
 * 改写为 /<path> 并附加 BasicAuth，转发到 sqlmapapi:8775。
 *
 * 这样前端无需关心 sqlmapapi 的 BasicAuth 凭据，
 * 也无需直接暴露 8775 端口（保持单端口 8082 出口）。
 */

// ProxyHandler 返回反向代理 HTTP Handler
func (m *Manager) ProxyHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !m.IsRunning() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{
				"success": false,
				"message": "sqlmapapi subprocess not running",
			})
			return
		}

		// 危险选项默认拦截：option/set 是 os-shell、文件读写等能力的入口。
		if err := ValidateProxyRequest(r); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]interface{}{
				"success": false,
				"message": err.Error(),
			})
			return
		}

		// 计算上游 URL
		targetURL, err := url.Parse(m.BaseURL())
		if err != nil {
			http.Error(w, "invalid upstream URL", http.StatusInternalServerError)
			return
		}

		// 创建反向代理
		proxy := httputil.NewSingleHostReverseProxy(targetURL)
		originalDirector := proxy.Director
		proxy.Director = func(req *http.Request) {
			originalDirector(req)
			// 剥离 /api/sqlmap/proxy 前缀
			// 原 path: /api/sqlmap/proxy/task/new → /task/new
			stripPrefix := "/api/sqlmap/proxy"
			if strings.HasPrefix(req.URL.Path, stripPrefix) {
				req.URL.Path = strings.TrimPrefix(req.URL.Path, stripPrefix)
				if req.URL.Path == "" {
					req.URL.Path = "/"
				}
			}
			// 管理台会话凭据不得进入 Python 子进程链路
			req.Header.Del("Cookie")
			req.Header.Del("Authorization")
			// 附加 BasicAuth
			user, pass := m.Credentials()
			if user != "" && pass != "" {
				req.SetBasicAuth(user, pass)
			}
			// 不转发原始 Host，避免上游拒绝
			req.Host = targetURL.Host
		}

		// 上游错误只返回固定文案，避免内部拓扑与错误细节外泄
		proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
			writeJSON(w, http.StatusBadGateway, map[string]interface{}{
				"success": false,
				"message": "sqlmapapi 上游不可用",
			})
		}

		proxy.ServeHTTP(w, r)
	}
}

// StatusHandler 返回 manager 状态 JSON
func (m *Manager) StatusHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, m.GetStatus())
}

// writeJSON 工具函数：写 JSON 响应
func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

// jsonDecode 工具函数：从 reader 解 JSON
func jsonDecode(r io.Reader, v interface{}) error {
	return json.NewDecoder(r).Decode(v)
}
