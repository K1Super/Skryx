// Package approval 实现高危动作的一次性显式确认。
// 审批绑定执行范围哈希：确认的是“这一组参数”，换参数即失效；消费使用原子更新，重复 nonce 只执行一次。
package approval

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"skryx/scanner/models"
)

var (
	ErrInvalid       = errors.New("审批参数不合法")
	ErrNotFound      = errors.New("审批不存在")
	ErrNotPending    = errors.New("审批不处于待确认状态")
	ErrNotApproved   = errors.New("审批未确认、已过期或已被使用")
	ErrScopeMismatch = errors.New("执行范围与审批范围不一致")
)

// Repository 是审批状态机所需的持久化能力。
type Repository interface {
	CreateApproval(ctx context.Context, approval *models.Approval) error
	GetApproval(ctx context.Context, id string) (*models.Approval, error)
	ApproveApproval(ctx context.Context, id, approvedBy string) (int64, error)
	ConsumeApproval(ctx context.Context, nonce string, scopeHash []byte) (*models.Approval, error)
	RevokeApproval(ctx context.Context, id string) (int64, error)
	ListApprovals(ctx context.Context, status string, limit, offset int) ([]*models.Approval, int, error)
}

// Request 是申请一次高危动作的输入，同时决定范围哈希。
type Request struct {
	SubjectType string                 `json:"subject_type"`
	SubjectID   string                 `json:"subject_id"`
	Action      string                 `json:"action"`
	Capability  string                 `json:"capability"`
	Module      string                 `json:"module"`
	Params      map[string]interface{} `json:"params"`
	Limits      map[string]interface{} `json:"limits"`
	TTL         time.Duration          `json:"-"`
}

// Service 负责审批的创建、确认、撤销与消费。
type Service struct {
	repo   Repository
	now    func() time.Time
	maxTTL time.Duration
}

const (
	defaultTTL = 15 * time.Minute
	maxTTL     = 30 * time.Minute
)

var modulePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

func New(repo Repository) *Service {
	return &Service{repo: repo, now: time.Now, maxTTL: maxTTL}
}

// ScopeHash 计算执行范围哈希；审批创建与执行前必须使用同一组字段。
func ScopeHash(req Request) ([]byte, error) {
	scope := struct {
		SubjectType string                 `json:"subject_type"`
		SubjectID   string                 `json:"subject_id"`
		Action      string                 `json:"action"`
		Capability  string                 `json:"capability"`
		Module      string                 `json:"module"`
		Params      map[string]interface{} `json:"params"`
	}{
		SubjectType: req.SubjectType,
		SubjectID:   req.SubjectID,
		Action:      req.Action,
		Capability:  req.Capability,
		Module:      req.Module,
		Params:      req.Params,
	}
	data, err := json.Marshal(scope)
	if err != nil {
		return nil, fmt.Errorf("%w: 参数无法序列化", ErrInvalid)
	}
	sum := sha256.Sum256(data)
	return sum[:], nil
}

// Create 创建待确认审批，TTL 不得超过上限。
func (s *Service) Create(ctx context.Context, req Request) (*models.Approval, error) {
	if err := validateRequest(req); err != nil {
		return nil, err
	}
	hash, err := ScopeHash(req)
	if err != nil {
		return nil, err
	}
	ttl := req.TTL
	if ttl <= 0 {
		ttl = defaultTTL
	}
	if ttl > s.maxTTL {
		ttl = s.maxTTL
	}
	nonceBytes := make([]byte, 32)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, fmt.Errorf("生成审批 nonce 失败: %w", err)
	}
	now := s.now()
	approval := &models.Approval{
		ID:          uuid.NewString(),
		SubjectType: req.SubjectType,
		SubjectID:   req.SubjectID,
		Action:      req.Action,
		ScopeHash:   hash,
		Limits:      req.Limits,
		ExpiresAt:   now.Add(ttl),
		Nonce:       base64.RawURLEncoding.EncodeToString(nonceBytes),
		Status:      "pending",
		CreatedAt:   now,
	}
	if approval.Limits == nil {
		approval.Limits = map[string]interface{}{}
	}
	if err := s.repo.CreateApproval(ctx, approval); err != nil {
		return nil, fmt.Errorf("创建审批失败: %w", err)
	}
	return approval, nil
}

// Approve 确认一条待确认审批，返回失败原因可由调用方映射为 409。
func (s *Service) Approve(ctx context.Context, id, actor string) (*models.Approval, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return nil, fmt.Errorf("%w: 确认人不能为空", ErrInvalid)
	}
	if _, err := uuid.Parse(strings.TrimSpace(id)); err != nil {
		return nil, ErrNotFound
	}
	affected, err := s.repo.ApproveApproval(ctx, id, actor)
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, s.explainUnavailable(ctx, id)
	}
	return s.repo.GetApproval(ctx, id)
}

// Revoke 撤销尚未消费的审批。
func (s *Service) Revoke(ctx context.Context, id string) error {
	if _, err := uuid.Parse(strings.TrimSpace(id)); err != nil {
		return ErrNotFound
	}
	affected, err := s.repo.RevokeApproval(ctx, id)
	if err != nil {
		return err
	}
	if affected == 0 {
		if _, err := s.repo.GetApproval(ctx, id); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		return ErrNotPending
	}
	return nil
}

// Consume 原子消费审批；范围哈希不一致、过期或重复使用都会被拒绝。
func (s *Service) Consume(ctx context.Context, nonce string, req Request) (*models.Approval, error) {
	if strings.TrimSpace(nonce) == "" {
		return nil, fmt.Errorf("%w: nonce 不能为空", ErrInvalid)
	}
	hash, err := ScopeHash(req)
	if err != nil {
		return nil, err
	}
	approval, err := s.repo.ConsumeApproval(ctx, nonce, hash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotApproved
		}
		return nil, err
	}
	if approval.SubjectID != req.SubjectID || approval.Action != req.Action {
		return nil, ErrScopeMismatch
	}
	return approval, nil
}

// List 分页查询审批。
func (s *Service) List(ctx context.Context, status string, page, pageSize int) ([]*models.Approval, int, int, int, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case "", "pending", "approved", "consumed", "expired", "revoked":
	default:
		return nil, 0, 0, 0, fmt.Errorf("%w: status 不合法", ErrInvalid)
	}
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 200 {
		pageSize = 200
	}
	items, total, err := s.repo.ListApprovals(ctx, status, pageSize, (page-1)*pageSize)
	return items, total, page, pageSize, err
}

func (s *Service) explainUnavailable(ctx context.Context, id string) error {
	approval, err := s.repo.GetApproval(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	switch approval.Status {
	case "pending":
		if !s.now().Before(approval.ExpiresAt) {
			return ErrNotApproved
		}
		return ErrNotPending
	case "approved":
		return ErrNotPending
	default:
		return ErrNotApproved
	}
}

func validateRequest(req Request) error {
	switch req.SubjectType {
	case "finding":
	default:
		return fmt.Errorf("%w: subject_type 仅支持 finding", ErrInvalid)
	}
	if _, err := uuid.Parse(strings.TrimSpace(req.SubjectID)); err != nil {
		return fmt.Errorf("%w: subject_id 必须为 UUID", ErrInvalid)
	}
	switch req.Action {
	case "exploit", "verify_s2", "verify_s3":
	default:
		return fmt.Errorf("%w: action 仅支持 exploit/verify_s2/verify_s3", ErrInvalid)
	}
	switch req.Capability {
	case "S2", "S3":
	default:
		return fmt.Errorf("%w: capability 仅支持 S2/S3", ErrInvalid)
	}
	if !modulePattern.MatchString(req.Module) {
		return fmt.Errorf("%w: module 不合法", ErrInvalid)
	}
	if len(req.Params) > 64 {
		return fmt.Errorf("%w: params 字段过多", ErrInvalid)
	}
	if data, err := json.Marshal(req.Params); err != nil {
		return fmt.Errorf("%w: params 无法序列化", ErrInvalid)
	} else if len(data) > 16<<10 {
		return fmt.Errorf("%w: params 超过 16KB", ErrInvalid)
	}
	if err := validateLimits(req.Limits); err != nil {
		return err
	}
	return nil
}

var limitRules = map[string][2]int64{
	"max_requests":         {1, 1000},
	"max_duration_seconds": {1, 600},
	"max_rows":             {1, 1000},
	"max_columns":          {1, 50},
	"max_upload_bytes":     {1, 10 << 20},
}

// validateLimits 对 S2/S3 的执行上限做白名单校验，未知键直接拒绝。
func validateLimits(limits map[string]interface{}) error {
	if limits == nil {
		return nil
	}
	for key, value := range limits {
		switch key {
		case "max_requests", "max_duration_seconds", "max_rows", "max_columns", "max_upload_bytes":
			number, ok := toInt64(value)
			if !ok {
				return fmt.Errorf("%w: %s 必须为整数", ErrInvalid, key)
			}
			rule := limitRules[key]
			if number < rule[0] || number > rule[1] {
				return fmt.Errorf("%w: %s 必须在 %d-%d 之间", ErrInvalid, key, rule[0], rule[1])
			}
		case "allowed_paths":
			if err := validatePaths(value); err != nil {
				return err
			}
		case "allowed_commands":
			if err := validateCommands(value); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: limits 包含未知字段 %s", ErrInvalid, key)
		}
	}
	return nil
}

func validatePaths(value interface{}) error {
	items, err := stringList(value)
	if err != nil {
		return err
	}
	if len(items) > 20 {
		return fmt.Errorf("%w: allowed_paths 不能超过 20 项", ErrInvalid)
	}
	for _, path := range items {
		if path == "" || len(path) > 512 {
			return fmt.Errorf("%w: allowed_paths 项长度非法", ErrInvalid)
		}
		for _, segment := range strings.Split(strings.ReplaceAll(path, "\\", "/"), "/") {
			if segment == ".." {
				return fmt.Errorf("%w: allowed_paths 禁止包含 ..", ErrInvalid)
			}
		}
	}
	return nil
}

func validateCommands(value interface{}) error {
	items, err := stringList(value)
	if err != nil {
		return err
	}
	if len(items) > 10 {
		return fmt.Errorf("%w: allowed_commands 不能超过 10 项", ErrInvalid)
	}
	pattern := regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9 ._/:-]{0,255}$`)
	for _, command := range items {
		if !pattern.MatchString(command) {
			return fmt.Errorf("%w: allowed_commands 含非法字符", ErrInvalid)
		}
	}
	return nil
}

func stringList(value interface{}) ([]string, error) {
	raw, ok := value.([]interface{})
	if !ok {
		if list, ok := value.([]string); ok {
			raw = make([]interface{}, 0, len(list))
			for _, item := range list {
				raw = append(raw, item)
			}
		} else {
			return nil, fmt.Errorf("%w: 限制项必须为字符串数组", ErrInvalid)
		}
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		text, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%w: 限制项必须为字符串数组", ErrInvalid)
		}
		out = append(out, strings.TrimSpace(text))
	}
	return out, nil
}

func toInt64(value interface{}) (int64, bool) {
	switch number := value.(type) {
	case float64:
		return int64(number), float64(int64(number)) == number
	case int:
		return int64(number), true
	case int64:
		return number, true
	case json.Number:
		parsed, err := number.Int64()
		return parsed, err == nil
	default:
		return 0, false
	}
}
