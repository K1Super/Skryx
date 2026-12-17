package offense

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"skryx/scanner/models"
)

var (
	ErrInvalidAsset         = errors.New("资产参数不合法")
	ErrInvalidAuthorization = errors.New("授权参数不合法")
	ErrAssetNotFound        = errors.New("资产不存在")
)

var domainPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// AuthorizationInput 是创建授权所需校验的输入。
type AuthorizationInput struct {
	AssetID      string
	Scope        map[string]interface{}
	AllowedCIDRs []string
	NotBefore    time.Time
	NotAfter     time.Time
	ApprovedBy   string
	DocumentRef  string
}

func (s *Service) CreateAsset(ctx context.Context, kind, value, environment string, tags []string) (*models.Asset, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	environment = strings.ToLower(strings.TrimSpace(environment))
	if environment == "" {
		environment = "prod"
	}
	switch environment {
	case "prod", "staging", "lab":
	default:
		return nil, fmt.Errorf("%w: environment 仅支持 prod/staging/lab", ErrInvalidAsset)
	}
	normalized, err := normalizeAsset(kind, value)
	if err != nil {
		return nil, err
	}
	normalizedTags, err := normalizeTags(tags)
	if err != nil {
		return nil, err
	}
	asset := &models.Asset{
		ID:          uuid.NewString(),
		Kind:        kind,
		Value:       strings.TrimSpace(value),
		Normalized:  normalized,
		Environment: environment,
		Tags:        normalizedTags,
		CreatedAt:   s.now(),
	}
	if err := s.store.CreateAsset(ctx, asset); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, fmt.Errorf("%w: 资产已存在", ErrInvalidAsset)
		}
		return nil, err
	}
	return asset, nil
}

func (s *Service) ListAssets(ctx context.Context, page, pageSize int) ([]*models.Asset, int, int, int, error) {
	page, pageSize = normalizePage(page, pageSize)
	items, total, err := s.store.ListAssets(ctx, pageSize, (page-1)*pageSize)
	return items, total, page, pageSize, err
}

func (s *Service) CreateAuthorization(ctx context.Context, input AuthorizationInput) (*models.Authorization, error) {
	asset, err := s.store.GetAsset(ctx, input.AssetID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAuthorization, ErrAssetNotFound)
	}
	now := s.now()
	if input.NotBefore.IsZero() {
		input.NotBefore = now
	}
	if input.NotAfter.IsZero() || !input.NotAfter.After(input.NotBefore) {
		return nil, fmt.Errorf("%w: 授权结束时间必须晚于开始时间", ErrInvalidAuthorization)
	}
	if !input.NotAfter.After(now) {
		return nil, fmt.Errorf("%w: 授权结束时间必须晚于当前时间", ErrInvalidAuthorization)
	}
	scope, err := normalizeScope(input.Scope)
	if err != nil {
		return nil, err
	}
	cidrs, err := normalizeCIDRs(input.AllowedCIDRs)
	if err != nil {
		return nil, err
	}
	documentRef := strings.TrimSpace(input.DocumentRef)
	if documentRef == "" || len(documentRef) > 256 {
		return nil, fmt.Errorf("%w: document_ref 必填且不超过 256 字符", ErrInvalidAuthorization)
	}
	approvedBy := strings.TrimSpace(input.ApprovedBy)
	if approvedBy == "" {
		return nil, fmt.Errorf("%w: approved_by 不能为空", ErrInvalidAuthorization)
	}
	auth := &models.Authorization{
		ID:           uuid.NewString(),
		AssetID:      asset.ID,
		AssetValue:   asset.Value,
		Scope:        scope,
		AllowedCIDRs: cidrs,
		NotBefore:    input.NotBefore,
		NotAfter:     input.NotAfter,
		ApprovedBy:   approvedBy,
		DocumentRef:  documentRef,
		Status:       "active",
		CreatedAt:    now,
	}
	if err := s.store.CreateAuthorization(ctx, auth); err != nil {
		return nil, err
	}
	return auth, nil
}

func (s *Service) ListAuthorizations(ctx context.Context, status string, page, pageSize int) ([]*models.Authorization, int, int, int, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case "", "active", "expired", "revoked":
	default:
		return nil, 0, 0, 0, fmt.Errorf("%w: status 不合法", ErrInvalidAuthorization)
	}
	page, pageSize = normalizePage(page, pageSize)
	items, total, err := s.store.ListAuthorizations(ctx, status, pageSize, (page-1)*pageSize)
	return items, total, page, pageSize, err
}

func (s *Service) RevokeAuthorization(ctx context.Context, id string) error {
	if _, err := uuid.Parse(strings.TrimSpace(id)); err != nil {
		return ErrAuthorizationNotFound
	}
	affected, err := s.store.RevokeAuthorization(ctx, id)
	if err != nil {
		return err
	}
	if affected == 0 {
		return fmt.Errorf("%w: 仅 active 授权可吊销", ErrAuthorizationInactive)
	}
	return nil
}

func normalizeAsset(kind, value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("%w: 资产值不能为空", ErrInvalidAsset)
	}
	switch kind {
	case "domain":
		host := strings.ToLower(strings.TrimSuffix(value, "."))
		if strings.ContainsAny(host, "/:@ \t\r\n") || !domainPattern.MatchString(host) {
			return "", fmt.Errorf("%w: 域名格式不合法", ErrInvalidAsset)
		}
		return host, nil
	case "ip":
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return "", fmt.Errorf("%w: IP 格式不合法", ErrInvalidAsset)
		}
		return addr.Unmap().String(), nil
	case "cidr":
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return "", fmt.Errorf("%w: CIDR 格式不合法", ErrInvalidAsset)
		}
		return prefix.Masked().String(), nil
	case "url":
		parsed, err := url.Parse(value)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return "", fmt.Errorf("%w: URL 必须为 http/https 且包含主机", ErrInvalidAsset)
		}
		if parsed.RawQuery != "" || parsed.Fragment != "" {
			return "", fmt.Errorf("%w: URL 资产不能包含查询串或片段", ErrInvalidAsset)
		}
		return strings.ToLower(parsed.Scheme + "://" + parsed.Host), nil
	default:
		return "", fmt.Errorf("%w: kind 仅支持 domain/ip/cidr/url", ErrInvalidAsset)
	}
}

func normalizeScope(raw map[string]interface{}) (map[string]interface{}, error) {
	scope := map[string]interface{}{}
	for key, value := range raw {
		switch key {
		case "paths", "exclude_paths":
			items, err := normalizePathList(value, key)
			if err != nil {
				return nil, err
			}
			scope[key] = items
		case "ports":
			ports, err := normalizePorts(value)
			if err != nil {
				return nil, err
			}
			scope[key] = ports
		case "methods":
			methods, err := normalizeMethods(value)
			if err != nil {
				return nil, err
			}
			scope[key] = methods
		default:
			return nil, fmt.Errorf("%w: 授权范围包含未知字段 %s", ErrInvalidAuthorization, key)
		}
	}
	return scope, nil
}

func normalizePathList(value interface{}, field string) ([]string, error) {
	items := interfaceList(value)
	out := make([]string, 0, len(items))
	seen := map[string]struct{}{}
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%w: %s 必须是字符串数组", ErrInvalidAuthorization, field)
		}
		path := strings.TrimSpace(text)
		if path == "" {
			continue
		}
		if len(path) > 200 || strings.ContainsAny(path, "?#\r\n\t") {
			return nil, fmt.Errorf("%w: %s 含非法路径 %s", ErrInvalidAuthorization, field, path)
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		path = strings.TrimSuffix(path, "/")
		if path == "" {
			path = "/"
		}
		if _, ok := seen[path]; ok {
			continue
		}
		seen[path] = struct{}{}
		out = append(out, path)
	}
	return out, nil
}

func normalizePorts(value interface{}) ([]int, error) {
	items := interfaceList(value)
	out := make([]int, 0, len(items))
	seen := map[int]struct{}{}
	for _, item := range items {
		var port int
		switch number := item.(type) {
		case float64:
			port = int(number)
		case int:
			port = number
		default:
			return nil, fmt.Errorf("%w: ports 必须是整数数组", ErrInvalidAuthorization)
		}
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("%w: 端口 %d 超出范围", ErrInvalidAuthorization, port)
		}
		if _, ok := seen[port]; ok {
			continue
		}
		seen[port] = struct{}{}
		out = append(out, port)
	}
	return out, nil
}

func normalizeMethods(value interface{}) ([]string, error) {
	items := interfaceList(value)
	out := make([]string, 0, len(items))
	seen := map[string]struct{}{}
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%w: methods 必须是字符串数组", ErrInvalidAuthorization)
		}
		method := strings.ToUpper(strings.TrimSpace(text))
		if method == "" {
			continue
		}
		if len(method) > 16 || strings.ContainsAny(method, " \t\r\n") {
			return nil, fmt.Errorf("%w: HTTP 方法不合法", ErrInvalidAuthorization)
		}
		if _, ok := seen[method]; ok {
			continue
		}
		seen[method] = struct{}{}
		out = append(out, method)
	}
	return out, nil
}

func normalizeCIDRs(values []string) ([]string, error) {
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(value); err == nil {
			out = append(out, prefix.Masked().String())
			continue
		}
		if addr, err := netip.ParseAddr(value); err == nil {
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			out = append(out, netip.PrefixFrom(addr, bits).String())
			continue
		}
		return nil, fmt.Errorf("%w: CIDR 不合法 %s", ErrInvalidAuthorization, value)
	}
	return out, nil
}

func normalizeTags(tags []string) ([]string, error) {
	out := make([]string, 0, len(tags))
	seen := map[string]struct{}{}
	for _, tag := range tags {
		tag = strings.TrimSpace(tag)
		if tag == "" {
			continue
		}
		if len(tag) > 64 || strings.ContainsAny(tag, "\r\n\t") {
			return nil, fmt.Errorf("%w: 标签不合法", ErrInvalidAsset)
		}
		if _, ok := seen[tag]; ok {
			continue
		}
		seen[tag] = struct{}{}
		out = append(out, tag)
		if len(out) > 32 {
			return nil, fmt.Errorf("%w: 标签数量不能超过 32", ErrInvalidAsset)
		}
	}
	return out, nil
}

func interfaceList(value interface{}) []interface{} {
	if items, ok := value.([]interface{}); ok {
		return items
	}
	if list, ok := value.([]string); ok {
		items := make([]interface{}, 0, len(list))
		for _, item := range list {
			items = append(items, item)
		}
		return items
	}
	return nil
}

func normalizePage(page, pageSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 200 {
		pageSize = 200
	}
	return page, pageSize
}
