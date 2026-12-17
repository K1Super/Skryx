package egress

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"go.uber.org/zap"
)

// Server 是本地 HTTP/CONNECT 正向代理，只服务持有任务令牌的扫描进程。
type Server struct {
	registry *Registry
	log      *zap.Logger
	server   *http.Server
	listener net.Listener
}

func NewServer(registry *Registry, addr string, log *zap.Logger) *Server {
	s := &Server{registry: registry, log: log}
	s.server = &http.Server{
		Addr:              addr,
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	return s
}

// Start 启动出站代理；调用方负责在关闭时调用 Close。
func (s *Server) Start() error {
	listener, err := net.Listen("tcp", s.server.Addr)
	if err != nil {
		return err
	}
	s.listener = listener
	go func() {
		if s.log != nil {
			s.log.Info("出站代理已启动", zap.String("addr", s.server.Addr))
		}
		if err := s.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			if s.log != nil {
				s.log.Error("出站代理异常退出", zap.Error(err))
			}
		}
	}()
	return nil
}

func (s *Server) Close() {
	if s.server == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.server.Shutdown(ctx)
	if s.listener != nil {
		_ = s.listener.Close()
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	policy, ok := s.registry.Lookup(proxyToken(r))
	if !ok {
		w.Header().Set("Proxy-Authenticate", `Basic realm="skryx-egress"`)
		http.Error(w, "proxy authorization required", http.StatusProxyAuthRequired)
		return
	}
	if !policy.allowRequest() {
		http.Error(w, "egress rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r, policy)
		return
	}
	s.handleHTTP(w, r, policy)
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request, policy *Policy) {
	if r.URL == nil || !r.URL.IsAbs() {
		http.Error(w, "absolute URL required", http.StatusBadRequest)
		return
	}
	if err := policy.Scope.CheckTarget(r.Context(), r.URL.String()); err != nil {
		if s.log != nil {
			s.log.Warn("出站请求被授权策略拒绝",
				zap.String("task", policy.TaskID), zap.String("host", r.URL.Hostname()), zap.Error(err))
		}
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Header = r.Header.Clone()
	removeHopByHop(out.Header)
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")

	resp, err := policy.transport.RoundTrip(out)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	removeHopByHop(resp.Header)
	for key, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request, policy *Policy) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		// CONNECT 可以省略端口；HTTPS 默认 443。
		host = r.Host
		port = "443"
	}
	if err := policy.Scope.CheckHostPort(r.Context(), host, atoiPort(port)); err != nil {
		if s.log != nil {
			s.log.Warn("CONNECT 目标被授权策略拒绝",
				zap.String("task", policy.TaskID), zap.String("host", host), zap.Error(err))
		}
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		return
	}
	targetConn, err := policy.DialContext(r.Context(), "tcp", net.JoinHostPort(host, port))
	if err != nil {
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		_ = clientConn.Close()
		return
	}

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = clientConn.Close()
		_ = targetConn.Close()
		return
	}
	go func() {
		defer clientConn.Close()
		defer targetConn.Close()
		_, _ = io.Copy(targetConn, clientConn)
	}()
	defer clientConn.Close()
	defer targetConn.Close()
	_, _ = io.Copy(clientConn, targetConn)
}

func proxyToken(r *http.Request) string {
	header := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if header == "" {
		return ""
	}
	const prefix = "Basic "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return ""
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[len(prefix):]))
	if err != nil {
		return ""
	}
	token, _, _ := strings.Cut(string(decoded), ":")
	return strings.TrimSpace(token)
}

func atoiPort(value string) int {
	port := 0
	for _, char := range value {
		if char < '0' || char > '9' {
			return 0
		}
		port = port*10 + int(char-'0')
	}
	return port
}

func removeHopByHop(header http.Header) {
	for _, value := range header.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if token = strings.TrimSpace(token); token != "" {
				header.Del(token)
			}
		}
	}
	hopByHop := []string{
		"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	}
	for _, key := range hopByHop {
		header.Del(key)
	}
}
