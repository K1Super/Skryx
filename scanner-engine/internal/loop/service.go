package loop

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"skryx/scanner/models"
)

var (
	// ErrNotFound 表示提案不存在。
	ErrNotFound = errors.New("闭环提案不存在")
	// ErrConflict 表示当前状态不允许该操作，或状态被并发修改。
	ErrConflict = errors.New("提案状态不允许该操作")
	// ErrCompileFailed 表示规则编译诊断未通过，提案保持 draft。
	ErrCompileFailed = errors.New("规则编译诊断未通过")
	// ErrReplayNotReady 表示回放前置条件未满足：站点缺少已验证域名或数据面未配置。
	ErrReplayNotReady = errors.New("闭环回放前置条件未满足")
)

// Repository 是闭环提案所需的持久化能力。
type Repository interface {
	NextLoopRuleID(ctx context.Context) (int, error)
	CreateLoopProposal(ctx context.Context, proposal *models.LoopProposal) error
	GetLoopProposal(ctx context.Context, id string) (*models.LoopProposal, error)
	ListLoopProposals(ctx context.Context, status, siteID string, limit, offset int) ([]*models.LoopProposal, int, error)
	UpdateLoopProposal(ctx context.Context, proposal *models.LoopProposal, fromStatus string) (bool, error)
	GetVulnerability(ctx context.Context, id string) (*models.Vulnerability, error)
	GetShieldSite(ctx context.Context, id string) (*models.ShieldSite, error)

	CreateReplaySamples(ctx context.Context, samples []*models.LoopReplaySample) (int, error)
	ListReplaySamples(ctx context.Context, siteID, kind, cwe string, limit int) ([]*models.LoopReplaySample, error)
	CountReplaySamples(ctx context.Context, siteID, kind, cwe string) (int, error)
	ListRecentShieldPassPaths(ctx context.Context, siteID string, limit int) ([]*models.LoopReplaySample, error)
	CreateLoopReplayRun(ctx context.Context, run *models.LoopReplayRun) error
	UpdateLoopReplayRun(ctx context.Context, run *models.LoopReplayRun) error
	GetLoopReplayRun(ctx context.Context, id string) (*models.LoopReplayRun, error)
	ListLoopReplayRuns(ctx context.Context, proposalID string, limit int) ([]*models.LoopReplayRun, error)

	ProposalCountsByCWE(ctx context.Context) ([]models.ProposalCWECount, error)
	ReplayAggregatesByCWE(ctx context.Context, since time.Time) ([]models.ReplayCWEAgg, error)
	SiteLoopSummaries(ctx context.Context) ([]models.SiteLoopSummary, error)
}

// Service 负责提案生成、编译诊断、回放验证与状态守卫。
type Service struct {
	repo Repository
	now  func() time.Time

	replayBaseURL string
	replayToken   string
	client        *http.Client
}

// New 创建闭环服务。
func New(repo Repository) *Service {
	return &Service{repo: repo, now: time.Now, client: &http.Client{Timeout: 10 * time.Second}}
}

// SetReplayTarget 配置回放目标：shield 数据面地址与共享令牌。
func (s *Service) SetReplayTarget(baseURL, token string) {
	s.replayBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	s.replayToken = strings.TrimSpace(token)
}

// SetReplayClient 注入测试用 HTTP 客户端。
func (s *Service) SetReplayClient(client *http.Client) {
	if client != nil {
		s.client = client
	}
}

// CreateInput 是从发现生成提案的输入。
type CreateInput struct {
	FindingID string
	SiteID    string
	Title     string
}

// Create 生成提案草案并立即编译；编译失败保留 draft 与诊断，不阻塞创建。
func (s *Service) Create(ctx context.Context, input CreateInput) (*models.LoopProposal, error) {
	findingID := strings.TrimSpace(input.FindingID)
	siteID := strings.TrimSpace(input.SiteID)
	if _, err := uuid.Parse(findingID); err != nil {
		return nil, fmt.Errorf("%w: finding_id 必须为 UUID", ErrInvalid)
	}
	if _, err := uuid.Parse(siteID); err != nil {
		return nil, fmt.Errorf("%w: site_id 必须为 UUID", ErrInvalid)
	}
	finding, err := s.repo.GetVulnerability(ctx, findingID)
	if err != nil {
		return nil, err
	}
	if finding.Status == "false_positive" {
		return nil, fmt.Errorf("%w: 误报发现不能生成防护提案", ErrInvalid)
	}
	site, err := s.repo.GetShieldSite(ctx, siteID)
	if err != nil {
		return nil, err
	}
	ruleID, err := s.repo.NextLoopRuleID(ctx)
	if err != nil {
		return nil, err
	}
	proposal, err := generateProposal(finding, site, ruleID, input.Title)
	if err != nil {
		return nil, err
	}
	if err := validateRuleInput(proposal.RuleText); err != nil {
		return nil, err
	}
	proposal.RuleDiff = ruleDiff(proposal.RuleText)
	proposal.Diagnosis = Diagnose(proposal.RuleText)
	if proposal.Diagnosis.OK {
		proposal.Status = models.ProposalCompiled
		proposal.CompiledAt = s.now().UTC()
	}
	if err := s.repo.CreateLoopProposal(ctx, proposal); err != nil {
		return nil, err
	}
	return s.repo.GetLoopProposal(ctx, proposal.ID)
}

// List 分页列出提案。
func (s *Service) List(ctx context.Context, status, siteID string, page, pageSize int) ([]*models.LoopProposal, int, int, int, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case "", models.ProposalDraft, models.ProposalCompiled, models.ProposalObserve,
		models.ProposalActive, models.ProposalRetired, models.ProposalRejected:
	default:
		return nil, 0, page, pageSize, fmt.Errorf("%w: status 不合法", ErrInvalid)
	}
	if siteID != "" {
		if _, err := uuid.Parse(siteID); err != nil {
			return nil, 0, page, pageSize, fmt.Errorf("%w: site_id 必须为 UUID", ErrInvalid)
		}
	}
	items, total, err := s.repo.ListLoopProposals(ctx, status, siteID, pageSize, (page-1)*pageSize)
	return items, total, page, pageSize, err
}

// Get 读取单个提案。
func (s *Service) Get(ctx context.Context, id string) (*models.LoopProposal, error) {
	if _, err := uuid.Parse(strings.TrimSpace(id)); err != nil {
		return nil, ErrNotFound
	}
	proposal, err := s.repo.GetLoopProposal(ctx, id)
	if err != nil {
		return nil, err
	}
	return proposal, nil
}

// Compile 重新执行编译诊断；失败时把状态回退到 draft，避免失败诊断进入部署。
func (s *Service) Compile(ctx context.Context, id string) (*models.LoopProposal, error) {
	proposal, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if proposal.Status != models.ProposalDraft && proposal.Status != models.ProposalCompiled {
		return nil, fmt.Errorf("%w: 只有 draft/compiled 状态可以编译", ErrConflict)
	}
	updated := *proposal
	updated.Diagnosis = Diagnose(updated.RuleText)
	updated.RuleDiff = ruleDiff(updated.RuleText)
	if updated.Diagnosis.OK {
		updated.Status = models.ProposalCompiled
		updated.CompiledAt = s.now().UTC()
	} else {
		updated.Status = models.ProposalDraft
	}
	ok, err := s.repo.UpdateLoopProposal(ctx, &updated, proposal.Status)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: 提案状态已被并发修改", ErrConflict)
	}
	result, err := s.repo.GetLoopProposal(ctx, id)
	if err != nil {
		return nil, err
	}
	if !result.Diagnosis.OK {
		return result, ErrCompileFailed
	}
	return result, nil
}

// Reject 驳回 draft/compiled 提案；已部署提案必须先回滚再驳回。
func (s *Service) Reject(ctx context.Context, id, reason string) (*models.LoopProposal, error) {
	proposal, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if proposal.Status != models.ProposalDraft && proposal.Status != models.ProposalCompiled {
		return nil, fmt.Errorf("%w: 已部署提案需先回滚再驳回", ErrConflict)
	}
	updated := *proposal
	updated.Status = models.ProposalRejected
	if updated.Sample == nil {
		updated.Sample = map[string]interface{}{}
	}
	if reason = strings.TrimSpace(reason); reason != "" {
		if len(reason) > 200 {
			reason = reason[:200]
		}
		updated.Sample["rejection_reason"] = reason
	}
	ok, err := s.repo.UpdateLoopProposal(ctx, &updated, proposal.Status)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: 提案状态已被并发修改", ErrConflict)
	}
	return s.repo.GetLoopProposal(ctx, id)
}

// Deploy 把编译通过的提案部署到观测态；数据面在下次热加载注入规则。
func (s *Service) Deploy(ctx context.Context, id string) (*models.LoopProposal, error) {
	proposal, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if proposal.Status != models.ProposalCompiled {
		return nil, fmt.Errorf("%w: 只有 compiled 状态可以部署观测", ErrConflict)
	}
	if !proposal.Diagnosis.OK {
		return nil, fmt.Errorf("%w: 诊断未通过的提案不能部署", ErrCompileFailed)
	}
	return s.transition(ctx, proposal, models.ProposalObserve, func(updated *models.LoopProposal) {
		updated.DeployedAt = s.now().UTC()
	})
}

// Promote 在连续两次回放通过后晋级为阻断态。
// 只统计当前提案版本、且最近连续两次 passed 的回放；版本变化后旧结果作废。
func (s *Service) Promote(ctx context.Context, id string) (*models.LoopProposal, error) {
	proposal, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if proposal.Status != models.ProposalObserve {
		return nil, fmt.Errorf("%w: 只有 observe 状态可以晋级", ErrConflict)
	}
	runs, err := s.repo.ListLoopReplayRuns(ctx, id, 10)
	if err != nil {
		return nil, err
	}
	consecutive := 0
	for _, run := range runs {
		if run.Status == models.LoopReplayRunning {
			continue
		}
		if run.ProposalVersion != proposal.Version {
			break
		}
		if run.Status != models.LoopReplayPassed {
			break
		}
		consecutive++
		if consecutive >= 2 {
			break
		}
	}
	if consecutive < 2 {
		return nil, fmt.Errorf("%w: 需要当前规则版本连续两次回放通过", ErrConflict)
	}
	return s.transition(ctx, proposal, models.ProposalActive, func(updated *models.LoopProposal) {
		updated.ActivatedAt = s.now().UTC()
	})
}

// Retire 回滚已部署提案；数据面在下次热加载移除规则。
func (s *Service) Retire(ctx context.Context, id string) (*models.LoopProposal, error) {
	proposal, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if proposal.Status != models.ProposalObserve && proposal.Status != models.ProposalActive {
		return nil, fmt.Errorf("%w: 只有已部署提案可以回滚", ErrConflict)
	}
	return s.transition(ctx, proposal, models.ProposalRetired, func(updated *models.LoopProposal) {
		updated.RetiredAt = s.now().UTC()
	})
}

func (s *Service) transition(ctx context.Context, proposal *models.LoopProposal, status string, mutate func(*models.LoopProposal)) (*models.LoopProposal, error) {
	updated := *proposal
	updated.Status = status
	if mutate != nil {
		mutate(&updated)
	}
	ok, err := s.repo.UpdateLoopProposal(ctx, &updated, proposal.Status)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: 提案状态已被并发修改", ErrConflict)
	}
	return s.repo.GetLoopProposal(ctx, proposal.ID)
}
