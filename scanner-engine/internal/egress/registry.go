// Package egress 提供统一的出站代理与授权策略执行。
// 外置工具（katana/nuclei/sqlmap）必须经由此代理，避免绕过授权边界。
package egress

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"go.uber.org/zap"
	"golang.org/x/time/rate"

	"skryx/scanner/internal/offense"
)

// ScopeResolver 把授权 ID 解析为不可变策略快照。
type ScopeResolver interface {
	ResolveScope(ctx context.Context, authzID string) (*offense.Scope, error)
}

// Policy 是单个扫描任务的出站策略。
type Policy struct {
	Token     string
	TaskID    string
	AuthzID   string
	ExpiresAt time.Time
	Scope     *offense.Scope

	limiter   *rate.Limiter
	transport *http.Transport
}

// Registry 维护任务令牌与出站策略的映射。
type Registry struct {
	mu       sync.RWMutex
	byToken  map[string]*Policy
	resolver ScopeResolver
	addr     string
	log      *zap.Logger
	now      func() time.Time
	stop     chan struct{}
	once     sync.Once
}

func NewRegistry(resolver ScopeResolver, addr string, log *zap.Logger) *Registry {
	r := &Registry{
		byToken:  make(map[string]*Policy),
		resolver: resolver,
		addr:     addr,
		log:      log,
		now:      time.Now,
		stop:     make(chan struct{}),
	}
	go r.cleanupLoop()
	return r
}

// Register 解析授权并签发任务令牌，返回令牌与代理地址。
func (r *Registry) Register(ctx context.Context, taskID, authzID string, ttl time.Duration) (string, string, error) {
	scope, err := r.resolver.ResolveScope(ctx, authzID)
	if err != nil {
		return "", "", err
	}
	if ttl <= 0 {
		ttl = 45 * time.Minute
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", "", fmt.Errorf("生成出站令牌失败: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	policy := &Policy{
		Token:     token,
		TaskID:    taskID,
		AuthzID:   authzID,
		ExpiresAt: r.now().Add(ttl),
		Scope:     scope,
		limiter:   rate.NewLimiter(rate.Limit(200), 200),
	}
	policy.transport = &http.Transport{
		Proxy:                 nil,
		DialContext:           policy.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	r.mu.Lock()
	r.byToken[token] = policy
	r.mu.Unlock()

	proxyURL := url.URL{Scheme: "http", User: url.User(token), Host: r.addr}
	return token, proxyURL.String(), nil
}

// ProxyURL 为外置利用工具签发一次性代理地址；调用方用完必须执行 release。
func (r *Registry) ProxyURL(ctx context.Context, taskID, authzID string, ttl time.Duration) (string, func(), error) {
	token, proxyURL, err := r.Register(ctx, taskID, authzID, ttl)
	if err != nil {
		return "", nil, err
	}
	return proxyURL, func() { r.Release(token) }, nil
}

// NewClient 为进程内验证器创建受同一授权策略约束的 HTTP 客户端。
// 重定向目标仍由 DialContext 校验，越界地址会在拨号阶段被拒绝。
func (r *Registry) NewClient(ctx context.Context, taskID, authzID string) (*http.Client, func(), error) {
	token, _, err := r.Register(ctx, taskID, authzID, 15*time.Minute)
	if err != nil {
		return nil, nil, err
	}
	r.mu.RLock()
	policy := r.byToken[token]
	r.mu.RUnlock()
	if policy == nil {
		r.Release(token)
		return nil, nil, fmt.Errorf("出站策略未注册")
	}
	client := &http.Client{
		Transport: policy.transport,
		Timeout:   30 * time.Second,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("重定向次数过多")
			}
			return nil
		},
	}
	release := func() { r.Release(token) }
	return client, release, nil
}

func (r *Registry) Release(token string) {
	if token == "" {
		return
	}
	r.mu.Lock()
	if policy, ok := r.byToken[token]; ok {
		policy.transport.CloseIdleConnections()
		delete(r.byToken, token)
	}
	r.mu.Unlock()
}

func (r *Registry) Lookup(token string) (*Policy, bool) {
	if token == "" {
		return nil, false
	}
	r.mu.RLock()
	policy, ok := r.byToken[token]
	r.mu.RUnlock()
	if !ok || r.now().After(policy.ExpiresAt) {
		return nil, false
	}
	return policy, true
}

func (r *Registry) Close() {
	r.once.Do(func() { close(r.stop) })
	r.mu.Lock()
	for token, policy := range r.byToken {
		policy.transport.CloseIdleConnections()
		delete(r.byToken, token)
	}
	r.mu.Unlock()
}

func (r *Registry) cleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-ticker.C:
			now := r.now()
			r.mu.Lock()
			for token, policy := range r.byToken {
				if now.After(policy.ExpiresAt) {
					policy.transport.CloseIdleConnections()
					delete(r.byToken, token)
				}
			}
			r.mu.Unlock()
		}
	}
}

// DialContext 校验目标并固定解析地址，防止 DNS 重绑定。
func (p *Policy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("出站目标格式不合法: %w", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return nil, fmt.Errorf("出站端口不合法: %w", err)
	}
	addresses, err := p.Scope.ResolveAllowed(ctx, host, port)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, addr := range addresses {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(addr.Unmap().String(), portText))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("没有可用地址")
	}
	return nil, lastErr
}

func (p *Policy) allowRequest() bool {
	if p.limiter == nil {
		return true
	}
	return p.limiter.Allow()
}
