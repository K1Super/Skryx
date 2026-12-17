package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"skryx/scanner/internal/shared/audit"
)

const (
	// SessionCookieName 是管理台会话 Cookie 名，HttpOnly + SameSite=Strict。
	SessionCookieName = "skryx_session"

	defaultSessionTTL   = 12 * time.Hour
	defaultSessionIdle  = 30 * time.Minute
	defaultMaxAttempts  = 5
	defaultLockout      = 15 * time.Minute
	maxSessionsPerUser  = 10
	sessionTokenBytes   = 32
	sessionCleanupEvery = time.Hour
)

var (
	ErrAlreadyInitialized = errors.New("管理员已初始化")
	ErrInvalidCredentials = errors.New("用户名或密码错误")
	ErrUnauthenticated    = errors.New("未登录或会话已过期")
	ErrCurrentPassword    = errors.New("当前密码不正确")
)

// LockedError 表示登录失败次数触发锁定，RetryAfter 为剩余等待时长。
type LockedError struct {
	RetryAfter time.Duration
}

func (e *LockedError) Error() string {
	return "登录尝试过于频繁，请稍后再试"
}

// Options 是认证模块的启动参数，零值字段按安全默认值填充。
type Options struct {
	DSN            string
	BindHost       string
	SessionTTL     time.Duration
	SessionIdle    time.Duration
	MaxAttempts    int
	Lockout        time.Duration
	AllowedHosts   []string
	AllowedOrigins []string
	TrustedProxies []string
}

// RequestMeta 记录发起请求的客户端信息，用于会话与审计。不包含任何请求体。
type RequestMeta struct {
	RemoteAddr string
	UserAgent  string
}

// Status 描述管理台初始化与登录状态。
type Status struct {
	Initialized   bool   `json:"initialized"`
	Authenticated bool   `json:"authenticated"`
	Username      string `json:"username,omitempty"`
}

// Manager 负责管理员账户、会话、登录限流、审计与 HTTP 访问守卫。
type Manager struct {
	store          *authStore
	auditWriter    *audit.Writer
	log            *zap.Logger
	sessionTTL     time.Duration
	sessionIdle    time.Duration
	limiter        *attemptLimiter
	allowedHosts   map[string]struct{}
	allowedOrigins map[string]struct{}
	trustedProxies trustedProxySet
	now            func() time.Time

	stop     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

// New 建立认证存储并启动过期会话清理。
func New(ctx context.Context, opts Options, log *zap.Logger) (*Manager, error) {
	if strings.TrimSpace(opts.DSN) == "" {
		return nil, errors.New("认证模块缺少数据库连接串")
	}
	if opts.SessionTTL <= 0 {
		opts.SessionTTL = defaultSessionTTL
	}
	if opts.SessionIdle <= 0 {
		opts.SessionIdle = defaultSessionIdle
	}
	if opts.SessionIdle > opts.SessionTTL {
		opts.SessionIdle = opts.SessionTTL
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = defaultMaxAttempts
	}
	if opts.Lockout <= 0 {
		opts.Lockout = defaultLockout
	}

	store, err := newAuthStore(ctx, opts.DSN)
	if err != nil {
		return nil, err
	}

	m := &Manager{
		store:          store,
		auditWriter:    audit.New(store.pool),
		log:            log,
		sessionTTL:     opts.SessionTTL,
		sessionIdle:    opts.SessionIdle,
		limiter:        newAttemptLimiter(opts.MaxAttempts, opts.Lockout, opts.Lockout),
		allowedHosts:   buildAllowedHosts(opts.BindHost, opts.AllowedHosts),
		allowedOrigins: buildAllowedOrigins(opts.AllowedOrigins),
		trustedProxies: buildTrustedProxies(opts.TrustedProxies),
		now:            time.Now,
		stop:           make(chan struct{}),
	}

	m.wg.Add(1)
	go m.cleanupLoop()
	return m, nil
}

// Close 停止后台清理并释放认证连接池。
func (m *Manager) Close() {
	m.stopOnce.Do(func() { close(m.stop) })
	m.wg.Wait()
	m.store.close()
}

// Initialized 返回是否已创建管理员账户。
func (m *Manager) Initialized(ctx context.Context) (bool, error) {
	return m.store.initialized(ctx)
}

// Status 汇总初始化与当前会话状态；会话无效时按未登录返回。
func (m *Manager) Status(ctx context.Context, r *http.Request) (Status, error) {
	initialized, err := m.store.initialized(ctx)
	if err != nil {
		return Status{}, err
	}
	status := Status{Initialized: initialized}
	if !initialized {
		return status, nil
	}

	token := sessionToken(r)
	if token == "" {
		return status, nil
	}
	now := m.now()
	_, username, err := m.store.sessionUser(ctx, hashToken(token), now, now.Add(-m.sessionIdle))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return status, nil
		}
		return Status{}, err
	}
	m.touchSession(ctx, token)
	status.Authenticated = true
	status.Username = username
	return status, nil
}

// Setup 创建唯一管理员并直接建立会话。账户已存在时返回 ErrAlreadyInitialized。
func (m *Manager) Setup(ctx context.Context, username, password string, meta RequestMeta) (string, error) {
	username = strings.TrimSpace(username)
	if err := ValidateUsername(username); err != nil {
		return "", err
	}
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return "", err
	}

	userID := uuid.NewString()
	created, err := m.store.createFirstUser(ctx, userID, username, hash)
	if err != nil {
		return "", err
	}
	if !created {
		return "", ErrAlreadyInitialized
	}

	token, err := m.createSession(ctx, userID, meta)
	if err != nil {
		return "", err
	}
	m.audit(ctx, auditEntry{
		Actor: username, Event: "setup", RemoteAddr: meta.RemoteAddr,
		UserAgent: meta.UserAgent, Detail: "创建唯一管理员账户",
	})
	return token, nil
}

// Login 校验口令并建立会话。失败次数达到阈值后按用户名与来源 IP 分别锁定。
func (m *Manager) Login(ctx context.Context, username, password string, meta RequestMeta) (string, error) {
	username = strings.TrimSpace(username)
	keys := m.limitKeys(username, meta.RemoteAddr)
	for _, key := range keys {
		if wait := m.limiter.RetryAfter(key); wait > 0 {
			m.audit(ctx, auditEntry{
				Actor: username, Event: "login_blocked", RemoteAddr: meta.RemoteAddr,
				UserAgent: meta.UserAgent, Detail: "锁定中",
			})
			return "", &LockedError{RetryAfter: wait}
		}
	}

	user, err := m.store.findUser(ctx, username)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			dummyVerify(password)
			m.recordLoginFailure(ctx, username, meta, keys, "账户不存在")
			return "", ErrInvalidCredentials
		}
		return "", err
	}
	if !VerifyPassword(user.PasswordHash, password) {
		m.recordLoginFailure(ctx, username, meta, keys, "口令校验失败")
		return "", ErrInvalidCredentials
	}

	for _, key := range keys {
		m.limiter.Reset(key)
	}
	token, err := m.createSession(ctx, user.ID, meta)
	if err != nil {
		return "", err
	}
	m.audit(ctx, auditEntry{
		Actor: user.Username, Event: "login_success", RemoteAddr: meta.RemoteAddr,
		UserAgent: meta.UserAgent,
	})
	return token, nil
}

// Logout 删除当前会话；令牌无效时视为已退出，不报错。
func (m *Manager) Logout(ctx context.Context, r *http.Request) error {
	token := sessionToken(r)
	if token == "" {
		return nil
	}
	tokenHash := hashToken(token)
	meta := requestMeta(r)
	now := m.now()
	_, username, lookupErr := m.store.sessionUser(ctx, tokenHash, now, now.Add(-m.sessionIdle))
	if err := m.store.deleteSession(ctx, tokenHash); err != nil {
		return err
	}
	if lookupErr == nil {
		m.audit(ctx, auditEntry{
			Actor: username, Event: "logout", RemoteAddr: meta.RemoteAddr,
			UserAgent: meta.UserAgent,
		})
	}
	return nil
}

// ChangePassword 校验当前口令后更新，并使其他会话立即失效。
// 当前口令校验失败计入与登录相同的限流器，阻止持有会话后的口令爆破。
func (m *Manager) ChangePassword(ctx context.Context, r *http.Request, current, next string) error {
	userID, username, _, err := m.authenticate(ctx, r)
	if err != nil {
		return err
	}
	if err := ValidatePassword(next); err != nil {
		return err
	}
	meta := requestMeta(r)
	keys := m.limitKeys(username, meta.RemoteAddr)
	for _, key := range keys {
		if wait := m.limiter.RetryAfter(key); wait > 0 {
			return &LockedError{RetryAfter: wait}
		}
	}
	user, err := m.store.findUser(ctx, username)
	if err != nil {
		return err
	}
	if !VerifyPassword(user.PasswordHash, current) {
		for _, key := range keys {
			m.limiter.Fail(key)
		}
		m.audit(ctx, auditEntry{
			Actor: username, Event: "password_change_failure", RemoteAddr: meta.RemoteAddr,
			UserAgent: meta.UserAgent, Detail: "当前口令错误",
		})
		return ErrCurrentPassword
	}
	hash, err := HashPassword(next)
	if err != nil {
		return err
	}
	if err := m.store.updatePassword(ctx, userID, hash); err != nil {
		return err
	}
	if err := m.store.deleteOtherSessions(ctx, userID, hashToken(sessionToken(r))); err != nil {
		return err
	}
	for _, key := range keys {
		m.limiter.Reset(key)
	}
	m.audit(ctx, auditEntry{
		Actor: username, Event: "password_change", RemoteAddr: meta.RemoteAddr,
		UserAgent: meta.UserAgent,
	})
	return nil
}

// recordLoginFailure 同时累计用户名与来源 IP 的失败次数并写审计。
func (m *Manager) recordLoginFailure(ctx context.Context, username string, meta RequestMeta, keys []string, detail string) {
	for _, key := range keys {
		m.limiter.Fail(key)
	}
	m.audit(ctx, auditEntry{
		Actor: username, Event: "login_failure", RemoteAddr: meta.RemoteAddr,
		UserAgent: meta.UserAgent, Detail: detail,
	})
}

func (m *Manager) limitKeys(username, remoteAddr string) []string {
	keys := make([]string, 0, 2)
	if username != "" {
		keys = append(keys, "user:"+strings.ToLower(username))
	}
	if ip := remoteIP(remoteAddr); ip != "" {
		keys = append(keys, "ip:"+ip)
	}
	return keys
}

func (m *Manager) createSession(ctx context.Context, userID string, meta RequestMeta) (string, error) {
	buf := make([]byte, sessionTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("生成会话令牌失败: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	expiresAt := m.now().Add(m.sessionTTL)
	if err := m.store.insertSession(ctx, uuid.NewString(), userID, hashToken(token),
		truncate(meta.RemoteAddr, 128), truncate(meta.UserAgent, 512), expiresAt); err != nil {
		return "", err
	}
	if err := m.store.trimSessions(ctx, userID, maxSessionsPerUser); err != nil && m.log != nil {
		m.log.Warn("裁剪管理员会话失败", zap.Error(err))
	}
	return token, nil
}

// authenticate 从 Cookie 解析并校验会话。
func (m *Manager) authenticate(ctx context.Context, r *http.Request) (userID, username, token string, err error) {
	token = sessionToken(r)
	if token == "" {
		return "", "", "", ErrUnauthenticated
	}
	now := m.now()
	userID, username, err = m.store.sessionUser(ctx, hashToken(token), now, now.Add(-m.sessionIdle))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", "", "", ErrUnauthenticated
		}
		return "", "", "", err
	}
	m.touchSession(ctx, token)
	return userID, username, token, nil
}

// touchSession 刷新会话空闲计时；失败只记录日志，不影响当前请求。
func (m *Manager) touchSession(ctx context.Context, token string) {
	if err := m.store.touchSession(ctx, hashToken(token), m.now()); err != nil && m.log != nil {
		m.log.Warn("刷新会话活跃时间失败", zap.Error(err))
	}
}

// SetSessionCookie 写入会话 Cookie；Secure 仅在 HTTPS 直连或可信代理声明时启用，
// 避免本地 HTTP 部署因 Secure 属性导致 Cookie 无法保存。
func (m *Manager) SetSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   m.isHTTPS(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(m.sessionTTL.Seconds()),
	})
}

// ClearSessionCookie 清除浏览器端会话 Cookie。
func (m *Manager) ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   false,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func (m *Manager) audit(ctx context.Context, entry auditEntry) {
	if m.log == nil || m.auditWriter == nil {
		return
	}
	entry.Path = truncate(entry.Path, 512)
	entry.Actor = truncate(entry.Actor, 64)
	entry.Detail = truncate(entry.Detail, 256)
	entry.UserAgent = truncate(entry.UserAgent, 512)

	detail, err := json.Marshal(map[string]interface{}{
		"method":      entry.Method,
		"path":        entry.Path,
		"status":      entry.Status,
		"remote_addr": truncate(entry.RemoteAddr, 128),
		"user_agent":  entry.UserAgent,
		"detail":      entry.Detail,
	})
	if err != nil {
		return
	}

	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := m.auditWriter.Append(auditCtx, audit.Event{
		Actor:        entry.Actor,
		Action:       entry.Event,
		ResourceType: "auth",
		ClientIP:     remoteIP(entry.RemoteAddr),
		Detail:       detail,
		OccurredAt:   m.now(),
	}); err != nil {
		m.log.Warn("写入认证审计失败", zap.String("event", entry.Event), zap.Error(err))
	}
}

// RecordAudit 记录控制面业务动作。调用方必须已完成认证。
func (m *Manager) RecordAudit(ctx context.Context, action, resourceType, resourceID string, detail map[string]interface{}) {
	if m.auditWriter == nil {
		return
	}
	actor := Actor(ctx)
	if actor == "" {
		actor = "system"
	}
	payload, err := json.Marshal(detail)
	if err != nil {
		return
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := m.auditWriter.Append(auditCtx, audit.Event{
		Actor:        actor,
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Detail:       payload,
		OccurredAt:   m.now(),
	}); err != nil && m.log != nil {
		m.log.Warn("写入业务审计失败", zap.String("action", action), zap.Error(err))
	}
}

func (m *Manager) cleanupLoop() {
	defer m.wg.Done()

	run := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		if _, err := m.store.deleteExpiredSessions(ctx, m.now()); err != nil && m.log != nil {
			m.log.Warn("清理过期会话失败", zap.Error(err))
		}
	}

	run()
	ticker := time.NewTicker(sessionCleanupEvery)
	defer ticker.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-ticker.C:
			run()
		}
	}
}

func sessionToken(r *http.Request) string {
	cookie, err := r.Cookie(SessionCookieName)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(cookie.Value)
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func requestMeta(r *http.Request) RequestMeta {
	return RequestMeta{RemoteAddr: r.RemoteAddr, UserAgent: r.UserAgent()}
}

func remoteIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err == nil {
		return host
	}
	return strings.TrimSpace(remoteAddr)
}

func (m *Manager) isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if !m.trustedProxies.contains(r.RemoteAddr) {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

// trustedProxySet 只接受显式配置的代理地址或网段。
type trustedProxySet struct {
	prefixes []netip.Prefix
}

func buildTrustedProxies(values []string) trustedProxySet {
	set := trustedProxySet{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(value); err == nil {
			set.prefixes = append(set.prefixes, prefix.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(value); err == nil {
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			set.prefixes = append(set.prefixes, netip.PrefixFrom(addr, bits))
		}
	}
	return set
}

func (s trustedProxySet) contains(remoteAddr string) bool {
	host := remoteIP(remoteAddr)
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	for _, prefix := range s.prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func truncate(value string, limit int) string {
	if limit <= 0 || len(value) <= limit {
		return value
	}
	// 按字节截断后移除残缺的多字节字符，保证审计字段是合法文本。
	return strings.ToValidUTF8(value[:limit], "")
}

// IsLoopbackHost 判断监听地址是否仅限本机。空地址会被视为监听全部网卡。
func IsLoopbackHost(host string) bool {
	host = normalizeHost(host)
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// buildAllowedHosts 汇总本机回环名、监听地址、本机网卡地址与显式白名单，
// 用于阻断 DNS rebinding 把请求 Host 伪造为外部域名。
func buildAllowedHosts(bindHost string, extra []string) map[string]struct{} {
	hosts := map[string]struct{}{
		"localhost": {},
		"127.0.0.1": {},
		"::1":       {},
	}
	add := func(host string) {
		if normalized := normalizeHost(host); normalized != "" {
			hosts[normalized] = struct{}{}
		}
	}

	if isWildcardHost(bindHost) {
		if addrs, err := net.InterfaceAddrs(); err == nil {
			for _, addr := range addrs {
				if ipNet, ok := addr.(*net.IPNet); ok {
					add(ipNet.IP.String())
				}
			}
		}
	} else {
		add(bindHost)
	}
	for _, host := range extra {
		add(host)
	}
	return hosts
}

func buildAllowedOrigins(extra []string) map[string]struct{} {
	origins := map[string]struct{}{
		"http://localhost:4000": {},
		"http://127.0.0.1:4000": {},
	}
	for _, origin := range extra {
		if normalized := normalizeOrigin(origin); normalized != "" {
			origins[normalized] = struct{}{}
		}
	}
	return origins
}

func normalizeOrigin(origin string) string {
	origin = strings.TrimSpace(strings.ToLower(origin))
	origin = strings.TrimSuffix(origin, "/")
	return origin
}

func isWildcardHost(host string) bool {
	normalized := normalizeHost(host)
	return normalized == "" || normalized == "0.0.0.0" || normalized == "::"
}

func normalizeHost(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	raw = strings.TrimSuffix(raw, ".")
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	return strings.Trim(raw, "[]")
}
