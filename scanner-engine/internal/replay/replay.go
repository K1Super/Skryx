// Package replay 实现只读请求重放工作台。
// 仅允许 GET/HEAD/OPTIONS；目标必须落在有效授权范围内；
// 响应正文截断到 256KB 后写入证据链，敏感请求/响应头在持久化前脱敏。
package replay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"skryx/scanner/models"
)

var (
	ErrInvalidRequest   = errors.New("重放参数不合法")
	ErrMethodNotAllowed = errors.New("重放仅允许 GET/HEAD/OPTIONS")
	ErrTargetDenied     = errors.New("目标未通过授权校验")
)

const (
	// MaxResponseBytes 是单次重放写入证据的响应正文上限。
	MaxResponseBytes = 256 << 10
	// DefaultTimeout 是单次重放的端到端超时。
	DefaultTimeout = 30 * time.Second

	maxURLLength     = 4096
	maxHeaderBytes   = 32 << 10
	maxHeaderCount   = 64
	maxHeaderValue   = 4096
	defaultUserAgent = "Skryx-Replay/1.0"
)

var allowedMethods = map[string]struct{}{
	http.MethodGet:     {},
	http.MethodHead:    {},
	http.MethodOptions: {},
}

// hopByHopHeaders 不参与重放：连接语义由当前客户端重新协商。
var hopByHopHeaders = map[string]struct{}{
	"connection":         {},
	"proxy-connection":   {},
	"keep-alive":         {},
	"proxy-authenticate": {},
	"transfer-encoding":  {},
	"te":                 {},
	"trailer":            {},
	"upgrade":            {},
	"content-length":     {},
	"host":               {},
}

// Repository 是重放记录所需的持久化能力。
type Repository interface {
	CreateReplayRun(ctx context.Context, run *models.ReplayRun) error
	GetReplayRun(ctx context.Context, id string) (*models.ReplayRun, error)
	ListReplayRuns(ctx context.Context, authzID string, limit, offset int) ([]*models.ReplayRun, int, error)
}

// ScopeChecker 校验目标是否在授权范围内，由 offense 服务实现。
type ScopeChecker interface {
	Check(ctx context.Context, authzID, target string) error
}

// ClientFactory 按授权创建受出站策略约束的 HTTP 客户端。
type ClientFactory interface {
	NewClient(ctx context.Context, taskID, authzID string) (*http.Client, func(), error)
}

// EvidenceWriter 写入重放响应证据。
type EvidenceWriter interface {
	Put(ctx context.Context, content []byte, mediaType, ownerType, ownerID string, pinned bool) (*models.EvidenceRef, error)
}

// Input 是一次重放请求。
type Input struct {
	AuthzID string
	Method  string
	URL     string
	Headers map[string]string
}

// Service 执行重放并把结果写入历史。
type Service struct {
	repo     Repository
	scope    ScopeChecker
	clients  ClientFactory
	evidence EvidenceWriter
	timeout  time.Duration
	now      func() time.Time
}

func New(repo Repository, scope ScopeChecker, clients ClientFactory, evidenceWriter EvidenceWriter) *Service {
	return &Service{
		repo:     repo,
		scope:    scope,
		clients:  clients,
		evidence: evidenceWriter,
		timeout:  DefaultTimeout,
		now:      time.Now,
	}
}

// Run 执行一次只读重放；网络失败也会落库，便于回看失败原因。
func (s *Service) Run(ctx context.Context, input Input) (*models.ReplayRun, error) {
	method, target, headers, err := normalizeInput(input)
	if err != nil {
		return nil, err
	}
	if err := s.scope.Check(ctx, input.AuthzID, target); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTargetDenied, err)
	}
	client, release, err := s.clients.NewClient(ctx, "", input.AuthzID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTargetDenied, err)
	}
	if release != nil {
		defer release()
	}
	if client.Timeout == 0 || client.Timeout > s.timeout {
		client.Timeout = s.timeout
	}

	run := &models.ReplayRun{
		ID:             uuid.NewString(),
		AuthzID:        input.AuthzID,
		Method:         method,
		URL:            target,
		RequestHeaders: maskHeaders(applicableHeaders(headers)),
		CreatedAt:      s.now(),
	}

	requestCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, method, target, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: URL 不合法", ErrInvalidRequest)
	}
	for key, value := range headers {
		if _, skipped := hopByHopHeaders[strings.ToLower(key)]; skipped {
			continue
		}
		request.Header.Set(key, value)
	}
	if request.Header.Get("User-Agent") == "" {
		request.Header.Set("User-Agent", defaultUserAgent)
	}

	started := s.now()
	response, err := client.Do(request)
	run.DurationMs = int(s.now().Sub(started).Milliseconds())
	if err != nil {
		run.Error = "请求失败: " + err.Error()
		return run, s.persist(ctx, run)
	}
	defer response.Body.Close()

	run.StatusCode = response.StatusCode
	run.ResponseHeaders = maskHeaders(collectHeaders(response.Header))
	body, readErr := readLimited(response.Body)
	if readErr != nil {
		run.Error = "读取响应正文失败: " + readErr.Error()
	}
	if len(body) > 0 && s.evidence != nil {
		ref, putErr := s.evidence.Put(ctx, body, evidenceMediaType(response.Header.Get("Content-Type")),
			"replay", run.ID, false)
		if putErr != nil {
			run.Error = joinError(run.Error, "写入重放证据失败: "+putErr.Error())
		} else {
			run.EvidenceRef = ref.ID
		}
	}
	return run, s.persist(ctx, run)
}

func (s *Service) persist(ctx context.Context, run *models.ReplayRun) error {
	if err := s.repo.CreateReplayRun(ctx, run); err != nil {
		return fmt.Errorf("写入重放记录失败: %w", err)
	}
	return nil
}

// List 返回分页后的重放历史，可按授权过滤。
func (s *Service) List(ctx context.Context, authzID string, page, pageSize int) ([]*models.ReplayRun, int, int, int, error) {
	authzID = strings.TrimSpace(authzID)
	if authzID != "" {
		if _, err := uuid.Parse(authzID); err != nil {
			return nil, 0, 0, 0, fmt.Errorf("%w: authz_id 必须为 UUID", ErrInvalidRequest)
		}
	}
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	items, total, err := s.repo.ListReplayRuns(ctx, authzID, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, 0, 0, err
	}
	return items, total, page, pageSize, nil
}

// Get 读取单条重放记录。
func (s *Service) Get(ctx context.Context, id string) (*models.ReplayRun, error) {
	if _, err := uuid.Parse(strings.TrimSpace(id)); err != nil {
		return nil, ErrInvalidRequest
	}
	return s.repo.GetReplayRun(ctx, id)
}

func normalizeInput(input Input) (string, string, map[string]string, error) {
	authzID := strings.TrimSpace(input.AuthzID)
	if _, err := uuid.Parse(authzID); err != nil {
		return "", "", nil, fmt.Errorf("%w: authz_id 必须为 UUID", ErrInvalidRequest)
	}
	method := strings.ToUpper(strings.TrimSpace(input.Method))
	if method == "" {
		method = http.MethodGet
	}
	if _, ok := allowedMethods[method]; !ok {
		return "", "", nil, ErrMethodNotAllowed
	}

	raw := strings.TrimSpace(input.URL)
	if raw == "" || len(raw) > maxURLLength {
		return "", "", nil, fmt.Errorf("%w: URL 为空或过长", ErrInvalidRequest)
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return "", "", nil, fmt.Errorf("%w: URL 不合法", ErrInvalidRequest)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", "", nil, fmt.Errorf("%w: 仅支持 http/https", ErrInvalidRequest)
	}
	parsed.Fragment = ""

	headers, err := normalizeHeaders(input.Headers)
	if err != nil {
		return "", "", nil, err
	}
	return method, parsed.String(), headers, nil
}

func normalizeHeaders(raw map[string]string) (map[string]string, error) {
	headers := make(map[string]string, len(raw))
	if len(raw) > maxHeaderCount {
		return nil, fmt.Errorf("%w: 请求头数量超过 %d", ErrInvalidRequest, maxHeaderCount)
	}
	total := 0
	for key, value := range raw {
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key == "" {
			continue
		}
		if !validHeaderName(key) || len(value) > maxHeaderValue {
			return nil, fmt.Errorf("%w: 请求头 %s 不合法", ErrInvalidRequest, key)
		}
		total += len(key) + len(value)
		if total > maxHeaderBytes {
			return nil, fmt.Errorf("%w: 请求头总大小超过 %d 字节", ErrInvalidRequest, maxHeaderBytes)
		}
		headers[key] = value
	}
	return headers, nil
}

func validHeaderName(name string) bool {
	if len(name) > 256 {
		return false
	}
	for _, char := range name {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= 'A' && char <= 'Z':
		case char >= '0' && char <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", char):
		default:
			return false
		}
	}
	return true
}

// applicableHeaders 返回实际会发送的请求头，避免历史里出现未发送的头。
func applicableHeaders(headers map[string]string) map[string]string {
	out := make(map[string]string, len(headers))
	for key, value := range headers {
		if _, skipped := hopByHopHeaders[strings.ToLower(key)]; skipped {
			continue
		}
		out[key] = value
	}
	return out
}

// maskHeaders 对凭据类请求/响应头做脱敏，只保留可审计的形状。
func maskHeaders(headers map[string]string) map[string]string {
	out := make(map[string]string, len(headers))
	for key, value := range headers {
		if isSensitiveHeader(key) {
			out[key] = "***"
			continue
		}
		out[key] = value
	}
	return out
}

func isSensitiveHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization", "proxy-authorization", "cookie", "set-cookie":
		return true
	}
	return strings.Contains(lower, "token") || strings.Contains(lower, "secret") || strings.Contains(lower, "password")
}

func collectHeaders(header http.Header) map[string]string {
	out := make(map[string]string, len(header))
	for key, values := range header {
		out[key] = strings.Join(values, ", ")
	}
	return out
}

// readLimited 最多读取 MaxResponseBytes，超出部分丢弃。
func readLimited(body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, MaxResponseBytes))
	if err != nil {
		return data, err
	}
	return data, nil
}

// evidenceMediaType 只采用证据服务允许的媒体类型，其余按二进制保存。
func evidenceMediaType(contentType string) string {
	if contentType == "" {
		return "application/octet-stream"
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return "application/octet-stream"
	}
	switch mediaType {
	case "application/json", "application/pdf", "application/xml",
		"image/jpeg", "image/png", "text/csv", "text/html", "text/plain", "text/xml":
		return mediaType
	default:
		return "application/octet-stream"
	}
}

func joinError(current, next string) string {
	if current == "" {
		return next
	}
	return current + "; " + next
}
