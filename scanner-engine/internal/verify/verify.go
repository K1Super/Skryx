// Package verify 实现“漏洞类 → 验证步骤”的注册表与执行编排。
// 验证器只做非破坏性验证（S0/S1），有界读取与状态变更走审批后的利用流程。
package verify

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"skryx/scanner/models"
)

var (
	ErrUnsupported   = errors.New("该漏洞类没有可用的验证器")
	ErrInvalidTarget = errors.New("finding 缺少验证所需字段")
	ErrInProgress    = errors.New("该 finding 已有验证在进行中")
	ErrFindingClosed = errors.New("finding 已关闭，不再接受验证")
)

// 验证器类别，与 CWE 归一化结果一致。
const (
	ClassSQLi = "sqli"
	ClassXSS  = "xss"
	ClassSSRF = "ssrf"
	ClassRCE  = "rce"
)

// Target 是验证器所需的 finding 快照。
type Target struct {
	ID        string
	TaskID    string
	AuthzID   string
	Class     string
	URL       string
	Method    string
	Parameter string
	Payload   string
}

// Outcome 是验证器的结构化结论，Evidence 会作为证据正文入库。
type Outcome struct {
	Status    string // verified / failed / inconclusive
	Summary   string
	Detail    map[string]interface{}
	Evidence  []byte
	MediaType string
}

// Verifier 是单一漏洞类的验证实现，必须幂等、可重试、可取消。
type Verifier interface {
	Class() string
	Verify(ctx context.Context, target *Target) (Outcome, error)
}

// ClientFactory 按 finding 的授权创建受出站策略约束的 HTTP 客户端。
type ClientFactory interface {
	NewClient(ctx context.Context, taskID, authzID string) (*http.Client, func(), error)
}

// Repository 是验证编排所需的持久化能力。
type Repository interface {
	GetFinding(ctx context.Context, id string) (*models.Vulnerability, error)
	CreateVerification(ctx context.Context, verification *models.Verification) error
	FinishVerification(ctx context.Context, id, status string, result map[string]interface{}, errMsg, evidenceRef string) error
	GetVerification(ctx context.Context, id string) (*models.Verification, error)
	ListVerifications(ctx context.Context, findingID string, limit int) ([]*models.Verification, error)
	StartFindingVerification(ctx context.Context, findingID string) (int64, error)
	FinishFindingVerification(ctx context.Context, findingID string, verified bool) error
}

// OASTIssuer 是带外验证所需的最小能力。
type OASTIssuer interface {
	Issue(ctx context.Context, findingID, authzID string) (*models.OASTToken, error)
	Wait(ctx context.Context, token string, since time.Time, timeout time.Duration) (*models.OASTInteraction, bool, error)
}

// EvidenceWriter 写入验证证据并返回引用。
type EvidenceWriter interface {
	Put(ctx context.Context, content []byte, mediaType, ownerType, ownerID string, pinned bool) (*models.EvidenceRef, error)
}

// Registry 保存类别到验证器的映射。
type Registry struct {
	verifiers map[string]Verifier
}

func NewRegistry(verifiers ...Verifier) *Registry {
	registry := &Registry{verifiers: map[string]Verifier{}}
	for _, verifier := range verifiers {
		registry.verifiers[verifier.Class()] = verifier
	}
	return registry
}

func (r *Registry) Get(class string) (Verifier, bool) {
	verifier, ok := r.verifiers[class]
	return verifier, ok
}

// Service 编排一次验证：创建记录、执行验证器、落证据并推进 finding 状态。
type Service struct {
	repo     Repository
	registry *Registry
	evidence EvidenceWriter
	now      func() time.Time
}

func New(repo Repository, registry *Registry, evidenceWriter EvidenceWriter) *Service {
	return &Service{repo: repo, registry: registry, evidence: evidenceWriter, now: time.Now}
}

// Verify 对指定 finding 执行一次验证并返回验证记录。
func (s *Service) Verify(ctx context.Context, findingID string) (*models.Verification, error) {
	findingID = strings.TrimSpace(findingID)
	if _, err := uuid.Parse(findingID); err != nil {
		return nil, ErrInvalidTarget
	}
	finding, err := s.repo.GetFinding(ctx, findingID)
	if err != nil {
		return nil, err
	}
	class := Classify(finding)
	if class == "" {
		return nil, ErrUnsupported
	}
	verifier, ok := s.registry.Get(class)
	if !ok {
		return nil, ErrUnsupported
	}
	if strings.TrimSpace(finding.AuthzID) == "" {
		return nil, ErrInvalidTarget
	}

	verification := &models.Verification{
		ID:        uuid.NewString(),
		FindingID: finding.ID,
		AuthzID:   finding.AuthzID,
		Class:     class,
		Verifier:  verifier.Class(),
		Status:    "running",
		Result:    map[string]interface{}{},
		CreatedAt: s.now(),
	}
	if err := s.repo.CreateVerification(ctx, verification); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrInProgress
		}
		return nil, fmt.Errorf("创建验证记录失败: %w", err)
	}
	affected, err := s.repo.StartFindingVerification(ctx, finding.ID)
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		_ = s.repo.FinishVerification(ctx, verification.ID, "failed", map[string]interface{}{}, "finding 已关闭", "")
		return nil, ErrFindingClosed
	}

	target := &Target{
		ID: finding.ID, TaskID: finding.TaskID, AuthzID: finding.AuthzID,
		Class: class, URL: finding.URL, Method: finding.Method,
		Parameter: finding.Parameter, Payload: finding.Payload,
	}
	outcome, verifyErr := verifier.Verify(ctx, target)
	if verifyErr != nil {
		status := "failed"
		if errors.Is(verifyErr, ErrUnsupported) || errors.Is(verifyErr, ErrInvalidTarget) {
			status = "inconclusive"
		}
		s.finish(ctx, finding.ID, verification.ID, status, Outcome{
			Status:  status,
			Summary: verifyErr.Error(),
			Detail:  map[string]interface{}{"class": class},
		}, verifyErr.Error())
		return s.repo.GetVerification(ctx, verification.ID)
	}

	evidenceRef := ""
	if len(outcome.Evidence) > 0 && s.evidence != nil {
		mediaType := outcome.MediaType
		if mediaType == "" {
			mediaType = "application/json"
		}
		ref, err := s.evidence.Put(ctx, outcome.Evidence, mediaType, "verification", verification.ID, false)
		if err != nil {
			s.fail(ctx, finding.ID, verification.ID, "写入验证证据失败: "+err.Error())
			return nil, err
		}
		evidenceRef = ref.ID
	}

	status := normalizeOutcome(outcome.Status)
	s.finish(ctx, finding.ID, verification.ID, status, outcome, evidenceRef)
	return s.repo.GetVerification(ctx, verification.ID)
}

// Verifications 返回 finding 的验证历史。
func (s *Service) Verifications(ctx context.Context, findingID string, limit int) ([]*models.Verification, error) {
	if _, err := uuid.Parse(strings.TrimSpace(findingID)); err != nil {
		return nil, ErrInvalidTarget
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	return s.repo.ListVerifications(ctx, findingID, limit)
}

func (s *Service) finish(ctx context.Context, findingID, verificationID, status string, outcome Outcome, evidenceRef string) {
	result := outcome.Detail
	if result == nil {
		result = map[string]interface{}{}
	}
	result["summary"] = outcome.Summary
	if err := s.repo.FinishVerification(ctx, verificationID, status, result, "", evidenceRef); err != nil {
		return
	}
	_ = s.repo.FinishFindingVerification(ctx, findingID, status == "verified")
}

func (s *Service) fail(ctx context.Context, findingID, verificationID, message string) {
	_ = s.repo.FinishVerification(ctx, verificationID, "failed", map[string]interface{}{"summary": message}, message, "")
	_ = s.repo.FinishFindingVerification(ctx, findingID, false)
}

func normalizeOutcome(status string) string {
	switch status {
	case "verified", "failed", "inconclusive":
		return status
	default:
		return "inconclusive"
	}
}

// Classify 把 finding 归一化为验证器类别；未知类别返回空字符串。
func Classify(finding *models.Vulnerability) string {
	cwe := strings.ToUpper(strings.TrimSpace(finding.CWEID))
	if cwe == "" {
		cwe = strings.ToUpper(strings.TrimSpace(finding.CWE))
	}
	switch cwe {
	case "CWE-89":
		return ClassSQLi
	case "CWE-79":
		return ClassXSS
	case "CWE-918":
		return ClassSSRF
	case "CWE-77", "CWE-78", "CWE-74":
		return ClassRCE
	}

	text := strings.ToLower(strings.TrimSpace(finding.Type + " " + finding.Category + " " + finding.Description))
	switch {
	case strings.Contains(text, "sql") && strings.Contains(text, "inject"):
		return ClassSQLi
	case strings.Contains(text, "xss") || strings.Contains(text, "cross-site scripting"):
		return ClassXSS
	case strings.Contains(text, "ssrf") || strings.Contains(text, "server-side request"):
		return ClassSSRF
	case strings.Contains(text, "command injection") || strings.Contains(text, "remote code execution") ||
		strings.Contains(text, "rce") || strings.Contains(text, "命令执行"):
		return ClassRCE
	default:
		return ""
	}
}

// BuildTargetURL 在参数上注入 payload；GET 为主，其他方法由调用方判定不支持。
func BuildTargetURL(rawURL, parameter, value string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("%w: URL 不合法", ErrInvalidTarget)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("%w: 仅支持 http/https", ErrInvalidTarget)
	}
	query := parsed.Query()
	if parameter == "" {
		return parsed.String(), nil
	}
	query.Set(parameter, value)
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
