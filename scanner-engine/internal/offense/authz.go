// Package offense 承载授权边界与后续验证/利用编排。
// 本文件只负责“目标是否在授权范围内”的判定，供规则层与传输层共同复用。
package offense

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"skryx/scanner/models"
)

var (
	ErrAuthorizationNotFound = errors.New("授权记录不存在")
	ErrAuthorizationInactive = errors.New("授权已失效或不在有效期内")
	ErrTargetOutOfScope      = errors.New("目标不在授权范围内")
	ErrTargetAddressDenied   = errors.New("目标地址被地址策略拒绝")
)

// Repository 是授权判定与资产管理所需的持久化能力。
type Repository interface {
	GetAuthorization(ctx context.Context, id string) (*models.Authorization, error)
	GetAsset(ctx context.Context, id string) (*models.Asset, error)
	CreateAsset(ctx context.Context, asset *models.Asset) error
	ListAssets(ctx context.Context, limit, offset int) ([]*models.Asset, int, error)
	CreateAuthorization(ctx context.Context, auth *models.Authorization) error
	ListAuthorizations(ctx context.Context, status string, limit, offset int) ([]*models.Authorization, int, error)
	RevokeAuthorization(ctx context.Context, id string) (int64, error)
}

// Resolver 解析目标域名，测试可注入假实现。
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Service 执行授权、资产与地址范围判定。
type Service struct {
	store    Repository
	resolver Resolver
	now      func() time.Time
}

func New(store Repository) *Service {
	return &Service{store: store, resolver: net.DefaultResolver, now: time.Now}
}

// Scope 是授权解析后的不可变策略快照。
// 出站代理与规则层复用同一份判定，避免各模块各自解释授权字段。
type Scope struct {
	AuthzID         string
	AssetKind       string
	AssetNormalized string
	AllowedCIDRs    []netip.Prefix
	Paths           []string
	ExcludePaths    []string
	Ports           map[int]struct{}
	resolver        Resolver
}

// ResolveScope 校验授权状态并生成策略快照。
func (s *Service) ResolveScope(ctx context.Context, authzID string) (*Scope, error) {
	if _, err := uuid.Parse(strings.TrimSpace(authzID)); err != nil {
		return nil, ErrAuthorizationNotFound
	}
	auth, err := s.store.GetAuthorization(ctx, authzID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAuthorizationNotFound
		}
		return nil, fmt.Errorf("读取授权失败: %w", err)
	}
	now := s.now()
	if auth.Status != "active" || now.Before(auth.NotBefore) || !now.Before(auth.NotAfter) {
		return nil, ErrAuthorizationInactive
	}
	asset, err := s.store.GetAsset(ctx, auth.AssetID)
	if err != nil {
		return nil, fmt.Errorf("读取资产失败: %w", err)
	}

	paths, excludes, ports, err := parseScope(auth.Scope)
	if err != nil {
		return nil, err
	}
	return &Scope{
		AuthzID:         auth.ID,
		AssetKind:       asset.Kind,
		AssetNormalized: strings.ToLower(asset.Normalized),
		AllowedCIDRs:    parsePrefixes(auth.AllowedCIDRs),
		Paths:           paths,
		ExcludePaths:    excludes,
		Ports:           ports,
		resolver:        s.resolver,
	}, nil
}

// Check 校验授权状态、资产匹配、路径/端口范围与地址策略。
func (s *Service) Check(ctx context.Context, authzID, target string) error {
	scope, err := s.ResolveScope(ctx, authzID)
	if err != nil {
		return err
	}
	return scope.CheckTarget(ctx, target)
}

// CheckTarget 校验完整 URL。
func (sc *Scope) CheckTarget(ctx context.Context, target string) error {
	parsed, err := parseTarget(target)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrTargetOutOfScope, err)
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return fmt.Errorf("%w: 缺少目标主机", ErrTargetOutOfScope)
	}
	if err := sc.CheckHostPort(ctx, host, targetPort(parsed)); err != nil {
		return err
	}
	if err := sc.checkPath(parsed.EscapedPath()); err != nil {
		return err
	}
	return nil
}

// CheckHostPort 校验主机与端口，供 CONNECT 目标复用。
func (sc *Scope) CheckHostPort(ctx context.Context, host string, port int) error {
	_, err := sc.ResolveAllowed(ctx, host, port)
	return err
}

// ResolveAllowed 校验主机/端口并返回通过策略的地址。
// 出站代理用它实现 DNS 固定：校验的地址与实际连接的地址是同一组。
func (sc *Scope) ResolveAllowed(ctx context.Context, host string, port int) ([]netip.Addr, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return nil, fmt.Errorf("%w: 缺少目标主机", ErrTargetOutOfScope)
	}
	addresses, err := sc.resolve(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("%w: 无法解析目标主机 %s", ErrTargetAddressDenied, host)
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("%w: 目标主机没有可用地址", ErrTargetAddressDenied)
	}
	if !sc.assetMatches(host, port, addresses) {
		return nil, fmt.Errorf("%w: 资产 %s 不匹配目标 %s", ErrTargetOutOfScope, sc.AssetNormalized, host)
	}
	if len(sc.Ports) > 0 {
		if _, ok := sc.Ports[port]; !ok {
			return nil, fmt.Errorf("%w: 目标端口 %d 不在授权端口列表", ErrTargetOutOfScope, port)
		}
	}
	for _, addr := range addresses {
		if !addressAllowed(addr, sc.AllowedCIDRs) {
			return nil, fmt.Errorf("%w: %s 不在允许的地址范围内", ErrTargetAddressDenied, addr)
		}
	}
	return addresses, nil
}

func (sc *Scope) assetMatches(host string, port int, addresses []netip.Addr) bool {
	switch sc.AssetKind {
	case "domain":
		return host == sc.AssetNormalized || strings.HasSuffix(host, "."+sc.AssetNormalized)
	case "ip":
		return host == sc.AssetNormalized
	case "cidr":
		prefix, err := netip.ParsePrefix(sc.AssetNormalized)
		if err != nil {
			return false
		}
		for _, addr := range addresses {
			if prefix.Contains(addr.Unmap()) {
				return true
			}
		}
		return false
	case "url":
		base, err := parseTarget(sc.AssetNormalized)
		if err != nil {
			return false
		}
		return strings.EqualFold(base.Hostname(), host) && targetPort(base) == port
	default:
		return false
	}
}

func (sc *Scope) checkPath(path string) error {
	if path == "" {
		path = "/"
	}
	if matchesPrefix(path, sc.ExcludePaths) {
		return fmt.Errorf("%w: 目标路径在排除范围内", ErrTargetOutOfScope)
	}
	if len(sc.Paths) > 0 && !matchesPrefix(path, sc.Paths) {
		return fmt.Errorf("%w: 目标路径不在授权范围内", ErrTargetOutOfScope)
	}
	return nil
}

func (sc *Scope) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resolver := sc.resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return resolver.LookupNetIP(lookupCtx, "ip", host)
}

func parseScope(raw map[string]interface{}) ([]string, []string, map[int]struct{}, error) {
	paths, err := normalizePathList(raw["paths"], "paths")
	if err != nil {
		return nil, nil, nil, err
	}
	excludes, err := normalizePathList(raw["exclude_paths"], "exclude_paths")
	if err != nil {
		return nil, nil, nil, err
	}
	ports := map[int]struct{}{}
	for _, port := range intList(raw["ports"]) {
		if port < 1 || port > 65535 {
			return nil, nil, nil, fmt.Errorf("%w: 端口 %d 超出范围", ErrTargetOutOfScope, port)
		}
		ports[port] = struct{}{}
	}
	return paths, excludes, ports, nil
}

func parseTarget(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("目标为空")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return nil, errors.New("目标格式不合法")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, errors.New("仅支持 http/https 目标")
	}
	return parsed, nil
}

func targetPort(parsed *url.URL) int {
	if value := parsed.Port(); value != "" {
		if port, err := net.LookupPort("tcp", value); err == nil {
			return port
		}
	}
	if parsed.Scheme == "https" {
		return 443
	}
	return 80
}

func matchesPrefix(path string, prefixes []string) bool {
	for _, prefix := range prefixes {
		prefix = strings.TrimSpace(prefix)
		if prefix == "" {
			continue
		}
		if !strings.HasPrefix(prefix, "/") {
			prefix = "/" + prefix
		}
		prefix = strings.TrimSuffix(prefix, "/")
		if prefix == "" || path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

func intList(value interface{}) []int {
	items, ok := value.([]interface{})
	if !ok {
		return nil
	}
	out := make([]int, 0, len(items))
	for _, item := range items {
		switch number := item.(type) {
		case float64:
			out = append(out, int(number))
		case int:
			out = append(out, number)
		}
	}
	return out
}

func parsePrefixes(values []string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(value); err == nil {
			prefixes = append(prefixes, prefix.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(value); err == nil {
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr, bits))
		}
	}
	return prefixes
}

// deniedPrefixes 覆盖 IsPrivate 未包含的特殊用途网段。
var deniedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func addressAllowed(addr netip.Addr, allowed []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, prefix := range allowed {
		if prefix.Contains(addr) {
			return true
		}
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	for _, prefix := range deniedPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}
