// Package shield 实现防护数据面的站点管理、域名归属验证与反向代理。
package shield

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"skryx/scanner/models"
)

var (
	ErrInvalid              = errors.New("防护站点参数不合法")
	ErrHostnameInUse        = errors.New("域名已归属其他站点")
	ErrBlockRequiresConfirm = errors.New("切换阻断模式需要二次确认")
	ErrBlockNotReady        = errors.New("阻断模式要求至少一个已验证域名")
	ErrVerification         = errors.New("域名归属验证失败")
	ErrSiteNotFound         = errors.New("站点不存在")
)

// Repository 是站点管理所需的持久化能力。
type Repository interface {
	EnsureDefaultShieldPolicy(ctx context.Context, id string) (*models.ShieldPolicy, error)
	GetDefaultShieldPolicy(ctx context.Context) (*models.ShieldPolicy, error)
	GetShieldPolicy(ctx context.Context, id string) (*models.ShieldPolicy, error)
	ListShieldPolicies(ctx context.Context) ([]*models.ShieldPolicy, error)
	CreateShieldPolicy(ctx context.Context, policy *models.ShieldPolicy) error
	CreateShieldSite(ctx context.Context, site *models.ShieldSite) error
	GetShieldSite(ctx context.Context, id string) (*models.ShieldSite, error)
	ListShieldSites(ctx context.Context, limit, offset int) ([]*models.ShieldSite, int, error)
	UpdateShieldSite(ctx context.Context, site *models.ShieldSite) error
	DeleteShieldSite(ctx context.Context, id string) error
	ListShieldHostnames(ctx context.Context, siteID string) ([]models.ShieldHostname, error)
	GetShieldHostname(ctx context.Context, hostname string) (*models.ShieldHostname, error)
	ShieldHostnamesInUse(ctx context.Context, hostnames []string, excludeSiteID string) ([]string, error)
	MarkShieldHostnameChecked(ctx context.Context, hostname string, verified bool, errMsg string) (*models.ShieldHostname, error)
}

// Resolver 解析域名 TXT，测试可注入假实现。
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// SiteInput 是创建/更新站点的输入；更新时零值表示沿用旧值。
type SiteInput struct {
	Name         string
	UpstreamURL  string
	TLSMode      string
	PolicyID     string
	Mode         string
	FailMode     string
	Enabled      *bool
	Hostnames    *[]string
	ConfirmBlock bool
}

// PolicyInput 是创建策略的输入。
type PolicyInput struct {
	Name               string
	ParanoiaLevel      int
	InboundThreshold   int
	OutboundThreshold  int
	RequestBodyLimit   int64
	ResponseBodyLimit  int64
	RateLimitPerSecond int
	ResponseCheck      bool
	RuleExclusions     []string
}

// Service 负责站点与策略的写路径校验。
type Service struct {
	repo     Repository
	resolver Resolver
	client   *http.Client
	now      func() time.Time
}

func New(repo Repository) *Service {
	return &Service{
		repo:     repo,
		resolver: net.DefaultResolver,
		client: &http.Client{
			Timeout: 8 * time.Second,
			CheckRedirect: func(request *http.Request, via []*http.Request) error {
				if len(via) >= 2 {
					return errors.New("验证请求重定向次数过多")
				}
				if via[0].URL.Hostname() != request.URL.Hostname() {
					return errors.New("验证请求不能跨主机重定向")
				}
				return nil
			},
		},
		now: time.Now,
	}
}

// EnsureDefaultPolicy 返回默认策略，不存在时创建。
func (s *Service) EnsureDefaultPolicy(ctx context.Context) (*models.ShieldPolicy, error) {
	return s.repo.EnsureDefaultShieldPolicy(ctx, uuid.NewString())
}

// Policies 列出全部策略。
func (s *Service) Policies(ctx context.Context) ([]*models.ShieldPolicy, error) {
	return s.repo.ListShieldPolicies(ctx)
}

// CreatePolicy 创建防护策略。
func (s *Service) CreatePolicy(ctx context.Context, input PolicyInput) (*models.ShieldPolicy, error) {
	policy := &models.ShieldPolicy{
		ID:                 uuid.NewString(),
		Name:               strings.TrimSpace(input.Name),
		ParanoiaLevel:      input.ParanoiaLevel,
		InboundThreshold:   input.InboundThreshold,
		OutboundThreshold:  input.OutboundThreshold,
		RequestBodyLimit:   input.RequestBodyLimit,
		ResponseBodyLimit:  input.ResponseBodyLimit,
		RateLimitPerSecond: input.RateLimitPerSecond,
		ResponseCheck:      input.ResponseCheck,
		RuleExclusions:     input.RuleExclusions,
	}
	if policy.Name == "" || len(policy.Name) > 128 {
		return nil, fmt.Errorf("%w: 策略名称不能为空且不超过 128 字节", ErrInvalid)
	}
	if policy.ParanoiaLevel == 0 {
		policy.ParanoiaLevel = 1
	}
	if policy.InboundThreshold == 0 {
		policy.InboundThreshold = 5
	}
	if policy.OutboundThreshold == 0 {
		policy.OutboundThreshold = 4
	}
	if policy.RequestBodyLimit == 0 {
		policy.RequestBodyLimit = 1 << 20
	}
	if policy.ResponseBodyLimit == 0 {
		policy.ResponseBodyLimit = 1 << 20
	}
	if policy.RuleExclusions == nil {
		policy.RuleExclusions = []string{}
	}
	if policy.ParanoiaLevel < 1 || policy.ParanoiaLevel > 4 {
		return nil, fmt.Errorf("%w: paranoia_level 必须在 1-4 之间", ErrInvalid)
	}
	if policy.RequestBodyLimit < 1024 || policy.RequestBodyLimit > 64<<20 ||
		policy.ResponseBodyLimit < 1024 || policy.ResponseBodyLimit > 64<<20 {
		return nil, fmt.Errorf("%w: 请求/响应正文上限必须在 1KB-64MB 之间", ErrInvalid)
	}
	if policy.RateLimitPerSecond < 0 || policy.RateLimitPerSecond > 100000 {
		return nil, fmt.Errorf("%w: rate_limit_per_second 必须在 0-100000 之间", ErrInvalid)
	}
	if err := s.repo.CreateShieldPolicy(ctx, policy); err != nil {
		return nil, err
	}
	return s.repo.GetShieldPolicy(ctx, policy.ID)
}

// Sites 分页列出站点。
func (s *Service) Sites(ctx context.Context, page, pageSize int) ([]*models.ShieldSite, int, int, int, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	items, total, err := s.repo.ListShieldSites(ctx, pageSize, (page-1)*pageSize)
	return items, total, page, pageSize, err
}

// Site 读取单个站点。
func (s *Service) Site(ctx context.Context, id string) (*models.ShieldSite, error) {
	if _, err := uuid.Parse(strings.TrimSpace(id)); err != nil {
		return nil, ErrSiteNotFound
	}
	return s.repo.GetShieldSite(ctx, id)
}

// CreateSite 创建站点，域名默认未验证。
func (s *Service) CreateSite(ctx context.Context, input SiteInput) (*models.ShieldSite, error) {
	name := strings.TrimSpace(input.Name)
	if name == "" || len(name) > 128 {
		return nil, fmt.Errorf("%w: 站点名称不能为空且不超过 128 字节", ErrInvalid)
	}
	upstream, err := NormalizeUpstream(input.UpstreamURL)
	if err != nil {
		return nil, err
	}
	mode, err := normalizeMode(input.Mode)
	if err != nil {
		return nil, err
	}
	failMode, err := normalizeFailMode(input.FailMode)
	if err != nil {
		return nil, err
	}
	tlsMode, err := normalizeTLSMode(input.TLSMode)
	if err != nil {
		return nil, err
	}
	if input.Hostnames == nil || len(*input.Hostnames) == 0 {
		return nil, fmt.Errorf("%w: 至少需要一个域名", ErrInvalid)
	}
	hostnames, err := normalizeHostnames(*input.Hostnames)
	if err != nil {
		return nil, err
	}
	if mode == "block" {
		if !input.ConfirmBlock {
			return nil, ErrBlockRequiresConfirm
		}
		return nil, ErrBlockNotReady
	}
	if taken, err := s.repo.ShieldHostnamesInUse(ctx, hostnames, ""); err != nil {
		return nil, err
	} else if len(taken) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrHostnameInUse, strings.Join(taken, ", "))
	}
	policyID, err := s.resolvePolicy(ctx, input.PolicyID)
	if err != nil {
		return nil, err
	}
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	site := &models.ShieldSite{
		ID:          uuid.NewString(),
		Name:        name,
		UpstreamURL: upstream,
		TLSMode:     tlsMode,
		PolicyID:    policyID,
		Mode:        mode,
		FailMode:    failMode,
		Enabled:     enabled,
	}
	for _, hostname := range hostnames {
		token, err := newVerificationToken()
		if err != nil {
			return nil, err
		}
		site.Hostnames = append(site.Hostnames, models.ShieldHostname{
			Hostname: hostname, SiteID: site.ID, VerificationToken: token, CreatedAt: s.now(),
		})
	}
	if err := s.repo.CreateShieldSite(ctx, site); err != nil {
		return nil, err
	}
	return s.repo.GetShieldSite(ctx, site.ID)
}

// UpdateSite 更新站点；切换 block 需要 confirm_block 与已验证域名。
func (s *Service) UpdateSite(ctx context.Context, id string, input SiteInput) (*models.ShieldSite, error) {
	existing, err := s.Site(ctx, id)
	if err != nil {
		return nil, err
	}
	if name := strings.TrimSpace(input.Name); name != "" {
		if len(name) > 128 {
			return nil, fmt.Errorf("%w: 站点名称不能超过 128 字节", ErrInvalid)
		}
		existing.Name = name
	}
	if strings.TrimSpace(input.UpstreamURL) != "" {
		upstream, err := NormalizeUpstream(input.UpstreamURL)
		if err != nil {
			return nil, err
		}
		existing.UpstreamURL = upstream
	}
	if strings.TrimSpace(input.Mode) != "" {
		mode, err := normalizeMode(input.Mode)
		if err != nil {
			return nil, err
		}
		existing.Mode = mode
	}
	if strings.TrimSpace(input.FailMode) != "" {
		failMode, err := normalizeFailMode(input.FailMode)
		if err != nil {
			return nil, err
		}
		existing.FailMode = failMode
	}
	if strings.TrimSpace(input.TLSMode) != "" {
		tlsMode, err := normalizeTLSMode(input.TLSMode)
		if err != nil {
			return nil, err
		}
		existing.TLSMode = tlsMode
	}
	if input.Enabled != nil {
		existing.Enabled = *input.Enabled
	}
	if strings.TrimSpace(input.PolicyID) != "" {
		policyID, err := s.resolvePolicy(ctx, input.PolicyID)
		if err != nil {
			return nil, err
		}
		existing.PolicyID = policyID
	}

	requested := existing.Hostnames
	if input.Hostnames != nil {
		hostnames, err := normalizeHostnames(*input.Hostnames)
		if err != nil {
			return nil, err
		}
		if len(hostnames) == 0 {
			return nil, fmt.Errorf("%w: 至少需要一个域名", ErrInvalid)
		}
		if taken, err := s.repo.ShieldHostnamesInUse(ctx, hostnames, existing.ID); err != nil {
			return nil, err
		} else if len(taken) > 0 {
			return nil, fmt.Errorf("%w: %s", ErrHostnameInUse, strings.Join(taken, ", "))
		}
		requested = buildHostnames(existing.ID, hostnames, existing.Hostnames, s.now())
	}
	existing.Hostnames = requested
	if existing.Mode == "block" {
		if !input.ConfirmBlock {
			return nil, ErrBlockRequiresConfirm
		}
		verified := false
		for _, hostname := range existing.Hostnames {
			if hostname.Verified() {
				verified = true
				break
			}
		}
		if !verified {
			return nil, ErrBlockNotReady
		}
	}

	if err := s.repo.UpdateShieldSite(ctx, existing); err != nil {
		return nil, err
	}
	return s.repo.GetShieldSite(ctx, existing.ID)
}

// DeleteSite 删除站点。
func (s *Service) DeleteSite(ctx context.Context, id string) error {
	return s.repo.DeleteShieldSite(ctx, id)
}

// VerifyHostname 通过 HTTP 文件或 DNS TXT 验证域名归属。
func (s *Service) VerifyHostname(ctx context.Context, siteID, hostname, method string) (*models.ShieldHostname, error) {
	normalized, err := NormalizeHostname(hostname)
	if err != nil {
		return nil, err
	}
	record, err := s.repo.GetShieldHostname(ctx, normalized)
	if err != nil {
		return nil, err
	}
	if record.SiteID != siteID {
		return nil, ErrSiteNotFound
	}
	if strings.TrimSpace(record.VerificationToken) == "" {
		return nil, fmt.Errorf("%w: 域名缺少验证令牌", ErrInvalid)
	}
	method = strings.ToLower(strings.TrimSpace(method))
	if method == "" {
		method = "file"
	}
	var verifyErr error
	switch method {
	case "file":
		verifyErr = s.verifyByFile(ctx, normalized, record.VerificationToken)
	case "dns":
		verifyErr = s.verifyByDNS(ctx, normalized, record.VerificationToken)
	default:
		return nil, fmt.Errorf("%w: method 仅支持 file 或 dns", ErrInvalid)
	}
	if verifyErr != nil {
		updated, markErr := s.repo.MarkShieldHostnameChecked(ctx, normalized, false, verifyErr.Error())
		if markErr != nil {
			return nil, markErr
		}
		return updated, fmt.Errorf("%w: %v", ErrVerification, verifyErr)
	}
	return s.repo.MarkShieldHostnameChecked(ctx, normalized, true, "")
}

func (s *Service) verifyByFile(ctx context.Context, hostname, token string) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://"+hostname+"/.well-known/skryx-verification.txt", nil)
	if err != nil {
		return errors.New("构造验证请求失败")
	}
	response, err := s.client.Do(request)
	if err != nil {
		return fmt.Errorf("获取验证文件失败: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("验证文件返回状态码 %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil {
		return fmt.Errorf("读取验证文件失败: %v", err)
	}
	value := strings.TrimSpace(string(body))
	if subtle.ConstantTimeCompare([]byte(value), []byte(token)) != 1 {
		return errors.New("验证文件内容与令牌不一致")
	}
	return nil
}

func (s *Service) verifyByDNS(ctx context.Context, hostname, token string) error {
	records, err := s.resolver.LookupTXT(ctx, "_skryx-verification."+hostname)
	if err != nil {
		return fmt.Errorf("查询 TXT 记录失败: %v", err)
	}
	for _, record := range records {
		if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(record)), []byte(token)) == 1 {
			return nil
		}
	}
	return errors.New("未找到匹配的 TXT 记录")
}

func (s *Service) resolvePolicy(ctx context.Context, policyID string) (string, error) {
	if strings.TrimSpace(policyID) == "" {
		policy, err := s.EnsureDefaultPolicy(ctx)
		if err != nil {
			return "", err
		}
		return policy.ID, nil
	}
	if _, err := uuid.Parse(policyID); err != nil {
		return "", fmt.Errorf("%w: policy_id 必须为 UUID", ErrInvalid)
	}
	if _, err := s.repo.GetShieldPolicy(ctx, policyID); err != nil {
		return "", err
	}
	return policyID, nil
}

func buildHostnames(siteID string, requested []string, existing []models.ShieldHostname, now time.Time) []models.ShieldHostname {
	known := make(map[string]models.ShieldHostname, len(existing))
	for _, hostname := range existing {
		known[hostname.Hostname] = hostname
	}
	out := make([]models.ShieldHostname, 0, len(requested))
	for _, hostname := range requested {
		if record, ok := known[hostname]; ok {
			out = append(out, record)
			continue
		}
		token, _ := newVerificationToken()
		out = append(out, models.ShieldHostname{
			Hostname: hostname, SiteID: siteID, VerificationToken: token, CreatedAt: now,
		})
	}
	return out
}

// NormalizeHostname 归一化并校验 Host 路由键；仅接受小写 ASCII 域名或 IPv4。
func NormalizeHostname(raw string) (string, error) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if host == "" || len(host) > 253 {
		return "", fmt.Errorf("%w: 域名不能为空或过长", ErrInvalid)
	}
	if strings.ContainsAny(host, "/\\?#@:* \t\r\n") {
		return "", fmt.Errorf("%w: 域名不能包含端口、通配符或控制字符", ErrInvalid)
	}
	if net.ParseIP(host) != nil {
		return host, nil
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", fmt.Errorf("%w: 域名 %s 格式不合法", ErrInvalid, raw)
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return "", fmt.Errorf("%w: 域名仅支持小写 ASCII 或 punycode", ErrInvalid)
			}
		}
	}
	return host, nil
}

func normalizeHostnames(values []string) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		hostname, err := NormalizeHostname(value)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[hostname]; ok {
			continue
		}
		seen[hostname] = struct{}{}
		out = append(out, hostname)
	}
	if len(out) > 50 {
		return nil, fmt.Errorf("%w: 单站点域名不能超过 50 个", ErrInvalid)
	}
	return out, nil
}

// NormalizeUpstream 校验上游地址，禁止用户信息、查询串与片段。
func NormalizeUpstream(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("%w: upstream_url 不合法", ErrInvalid)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("%w: upstream_url 仅支持 http/https", ErrInvalid)
	}
	if parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" {
		return "", fmt.Errorf("%w: upstream_url 不能包含用户信息、查询串或片段", ErrInvalid)
	}
	if strings.Contains(parsed.Path, "..") {
		return "", fmt.Errorf("%w: upstream_url 路径不能包含 ..", ErrInvalid)
	}
	return parsed.String(), nil
}

func normalizeMode(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "observe":
		return "observe", nil
	case "block":
		return "block", nil
	default:
		return "", fmt.Errorf("%w: mode 仅支持 observe 或 block", ErrInvalid)
	}
}

func normalizeFailMode(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "open":
		return "open", nil
	case "closed":
		return "closed", nil
	default:
		return "", fmt.Errorf("%w: fail_mode 仅支持 open 或 closed", ErrInvalid)
	}
}

func normalizeTLSMode(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "off":
		return "off", nil
	case "static", "acme":
		return strings.ToLower(strings.TrimSpace(value)), nil
	default:
		return "", fmt.Errorf("%w: tls_mode 仅支持 off/static/acme", ErrInvalid)
	}
}

func newVerificationToken() (string, error) {
	buffer := make([]byte, 24)
	if _, err := rand.Read(buffer); err != nil {
		return "", fmt.Errorf("生成验证令牌失败: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buffer), nil
}
