// Package oast 提供带外验证（OAST）：签发唯一子域名，收集 DNS/HTTP 回调并关联 finding。
// 默认只监听回环地址；公网区域委托必须显式开启，且 DNS 收集器不做递归。
package oast

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"
	"golang.org/x/time/rate"

	"skryx/scanner/models"
)

var (
	ErrInvalidToken = errors.New("OAST 令牌不合法")
	ErrDisabled     = errors.New("OAST 服务未启用")
)

// Repository 是 OAST 令牌与回调的持久化能力。
type Repository interface {
	CreateOASTToken(ctx context.Context, token *models.OASTToken) error
	GetOASTToken(ctx context.Context, token string) (*models.OASTToken, error)
	RevokeOASTToken(ctx context.Context, token string) (int64, error)
	InsertOASTInteraction(ctx context.Context, item *models.OASTInteraction) (bool, error)
	ListOASTInteractions(ctx context.Context, token, findingID string, limit int, before time.Time, beforeID string) ([]*models.OASTInteraction, error)
	FirstOASTInteractionAfter(ctx context.Context, token string, since time.Time) (*models.OASTInteraction, error)
}

// Config 定义 OAST 区域、应答地址与令牌有效期。
type Config struct {
	Domain   string
	AnswerIP string
	TTL      time.Duration
	Now      func() time.Time
	Log      *zap.Logger
}

// Service 负责令牌签发、回调落库与等待。
type Service struct {
	repo     Repository
	domain   string
	answerIP netip.Addr
	ttl      time.Duration
	now      func() time.Time
	limiter  *rate.Limiter
	log      *zap.Logger
}

var tokenPattern = regexp.MustCompile(`^[a-z0-9]{16,64}$`)

func New(repo Repository, cfg Config) (*Service, error) {
	domain := strings.ToLower(strings.TrimSpace(cfg.Domain))
	if domain == "" || !strings.Contains(domain, ".") {
		return nil, fmt.Errorf("%w: 区域必须为合法域名", ErrInvalidToken)
	}
	answer := netip.MustParseAddr("127.0.0.1")
	if strings.TrimSpace(cfg.AnswerIP) != "" {
		parsed, err := netip.ParseAddr(strings.TrimSpace(cfg.AnswerIP))
		if err != nil {
			return nil, fmt.Errorf("%w: 应答地址必须为合法 IP", ErrInvalidToken)
		}
		answer = parsed
	}
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	log := cfg.Log
	if log == nil {
		log = zap.NewNop()
	}
	return &Service{
		repo:     repo,
		domain:   domain,
		answerIP: answer,
		ttl:      ttl,
		now:      now,
		limiter:  rate.NewLimiter(rate.Limit(100), 200),
		log:      log,
	}, nil
}

// Domain 返回 OAST 区域。
func (s *Service) Domain() string { return s.domain }

// AnswerIP 返回 DNS A 记录应答地址。
func (s *Service) AnswerIP() netip.Addr { return s.answerIP }

// Issue 为 finding 签发唯一令牌。
func (s *Service) Issue(ctx context.Context, findingID, authzID string) (*models.OASTToken, error) {
	tokenBytes := make([]byte, 12)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, fmt.Errorf("生成 OAST 令牌失败: %w", err)
	}
	now := s.now()
	token := &models.OASTToken{
		Token:     hex.EncodeToString(tokenBytes),
		FindingID: strings.TrimSpace(findingID),
		AuthzID:   strings.TrimSpace(authzID),
		Status:    "active",
		CreatedAt: now,
		ExpiresAt: now.Add(s.ttl),
	}
	if err := s.repo.CreateOASTToken(ctx, token); err != nil {
		return nil, fmt.Errorf("登记 OAST 令牌失败: %w", err)
	}
	token.Host = s.Host(token.Token)
	return token, nil
}

// Host 返回可直接嵌入 payload 的子域名。
func (s *Service) Host(token string) string {
	return token + "." + s.domain
}

// Revoke 撤销令牌；撤销后的回调不再入库。
func (s *Service) Revoke(ctx context.Context, token string) error {
	if !tokenPattern.MatchString(token) {
		return ErrInvalidToken
	}
	_, err := s.repo.RevokeOASTToken(ctx, token)
	return err
}

// Interactions 游标分页查询回调。
func (s *Service) Interactions(ctx context.Context, token, findingID string, limit int, before time.Time, beforeID string) ([]*models.OASTInteraction, error) {
	if limit < 1 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	if token != "" && !tokenPattern.MatchString(token) {
		return nil, ErrInvalidToken
	}
	return s.repo.ListOASTInteractions(ctx, token, findingID, limit, before, beforeID)
}

// Wait 等待令牌在 since 之后的首个回调；超时返回 found=false，不视为错误。
func (s *Service) Wait(ctx context.Context, token string, since time.Time, timeout time.Duration) (*models.OASTInteraction, bool, error) {
	if !tokenPattern.MatchString(token) {
		return nil, false, ErrInvalidToken
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()

	for {
		item, err := s.repo.FirstOASTInteractionAfter(ctx, token, since)
		if err == nil {
			return item, true, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return nil, false, err
		}
		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-deadline.C:
			return nil, false, nil
		case <-ticker.C:
		}
	}
}

// HandleDNS 处理一次 DNS 查询：仅接受已签发的 active 令牌，其他情况返回 false。
func (s *Service) HandleDNS(ctx context.Context, queryName, qtype, remote string) (*models.OASTInteraction, bool) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(queryName), "."))
	token, ok := s.tokenFromHost(name)
	if !ok || !s.limiter.Allow() {
		return nil, false
	}
	record, ok := s.activeToken(ctx, token)
	if !ok {
		return nil, false
	}
	remoteAddr := normalizeRemote(remote)
	fingerprint := digest("dns|" + token + "|" + name + "|" + remoteAddr)
	item := &models.OASTInteraction{
		ID:          uuid.NewString(),
		Token:       token,
		FindingID:   record.FindingID,
		Protocol:    "dns",
		RemoteAddr:  remoteAddr,
		QueryName:   name,
		Detail:      map[string]interface{}{"qtype": strings.ToUpper(strings.TrimSpace(qtype))},
		Fingerprint: fingerprint,
		OccurredAt:  s.now(),
	}
	s.persist(ctx, item)
	return item, true
}

// HandleHTTP 处理一次 HTTP 回调，只保留方法、路径、来源与正文哈希。
func (s *Service) HandleHTTP(ctx context.Context, r *http.Request) (*models.OASTInteraction, bool) {
	host := strings.ToLower(strings.TrimSpace(r.Host))
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	token, ok := s.tokenFromHost(host)
	if !ok || !s.limiter.Allow() {
		return nil, false
	}
	record, ok := s.activeToken(ctx, token)
	if !ok {
		return nil, false
	}

	body := make([]byte, 0, 1024)
	if r.Body != nil {
		limited := io.LimitReader(r.Body, 4<<10)
		body, _ = io.ReadAll(limited)
	}
	bodyDigest := sha256.Sum256(body)
	path := r.URL.RequestURI()
	if len(path) > 512 {
		path = path[:512]
	}
	userAgent := r.UserAgent()
	if len(userAgent) > 256 {
		userAgent = userAgent[:256]
	}
	remoteAddr := normalizeRemote(r.RemoteAddr)
	fingerprint := digest("http|" + token + "|" + r.Method + "|" + path + "|" + remoteAddr + "|" + userAgent)
	item := &models.OASTInteraction{
		ID:         uuid.NewString(),
		Token:      token,
		FindingID:  record.FindingID,
		Protocol:   "http",
		RemoteAddr: remoteAddr,
		Method:     r.Method,
		Path:       path,
		UserAgent:  userAgent,
		Detail: map[string]interface{}{
			"host":         host,
			"body_sha256":  hex.EncodeToString(bodyDigest[:]),
			"body_bytes":   len(body),
			"content_type": r.Header.Get("Content-Type"),
		},
		Fingerprint: fingerprint,
		OccurredAt:  s.now(),
	}
	s.persist(ctx, item)
	return item, true
}

func (s *Service) activeToken(ctx context.Context, token string) (*models.OASTToken, bool) {
	record, err := s.repo.GetOASTToken(ctx, token)
	if err != nil {
		return nil, false
	}
	if record.Status != "active" || !s.now().Before(record.ExpiresAt) {
		return nil, false
	}
	return record, true
}

func (s *Service) persist(ctx context.Context, item *models.OASTInteraction) {
	if _, err := s.repo.InsertOASTInteraction(ctx, item); err != nil {
		s.log.Warn("写入 OAST 回调失败", zap.String("token", item.Token), zap.Error(err))
	}
}

// tokenFromHost 从子域名中提取令牌：仅允许一级标签，且必须是合法十六进制令牌。
func (s *Service) tokenFromHost(host string) (string, bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == s.domain || !strings.HasSuffix(host, "."+s.domain) {
		return "", false
	}
	label := strings.TrimSuffix(host, "."+s.domain)
	if strings.Contains(label, ".") || !tokenPattern.MatchString(label) {
		return "", false
	}
	return label, true
}

func normalizeRemote(raw string) string {
	raw = strings.TrimSpace(raw)
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.Trim(raw, "[]")
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}

func digest(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}
