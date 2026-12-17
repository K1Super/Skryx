package loop

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"skryx/scanner/models"
)

type fakeRepo struct {
	proposals map[string]*models.LoopProposal
	finding   *models.Vulnerability
	site      *models.ShieldSite
	nextID    int
	updateOK  bool

	attackSamples   []*models.LoopReplaySample
	businessSamples []*models.LoopReplaySample
	runs            map[string]*models.LoopReplayRun
	runOrder        []*models.LoopReplayRun

	proposalCounts []models.ProposalCWECount
	replayAggs     []models.ReplayCWEAgg
	siteSummaries  []models.SiteLoopSummary
}

func newFakeRepo(t *testing.T) *fakeRepo {
	t.Helper()
	site := testSite(5)
	site.Hostnames = []models.ShieldHostname{{
		Hostname: "app.test", SiteID: site.ID, VerifiedAt: time.Now(),
	}}
	return &fakeRepo{
		proposals: map[string]*models.LoopProposal{},
		finding: &models.Vulnerability{
			ID: uuid.NewString(), URL: "https://app.test/search?q=1", CWE: "CWE-89",
			Category: "injection", Severity: "high", Parameter: "q", Status: "verified",
		},
		site:     site,
		nextID:   990100,
		updateOK: true,
		runs:     map[string]*models.LoopReplayRun{},
	}
}

func (f *fakeRepo) NextLoopRuleID(context.Context) (int, error) {
	id := f.nextID
	f.nextID++
	return id, nil
}

func (f *fakeRepo) CreateLoopProposal(_ context.Context, proposal *models.LoopProposal) error {
	copied := *proposal
	f.proposals[proposal.ID] = &copied
	return nil
}

func (f *fakeRepo) GetLoopProposal(_ context.Context, id string) (*models.LoopProposal, error) {
	proposal, ok := f.proposals[id]
	if !ok {
		return nil, ErrNotFound
	}
	copied := *proposal
	return &copied, nil
}

func (f *fakeRepo) ListLoopProposals(context.Context, string, string, int, int) ([]*models.LoopProposal, int, error) {
	items := make([]*models.LoopProposal, 0, len(f.proposals))
	for _, proposal := range f.proposals {
		copied := *proposal
		items = append(items, &copied)
	}
	return items, len(items), nil
}

func (f *fakeRepo) UpdateLoopProposal(_ context.Context, proposal *models.LoopProposal, fromStatus string) (bool, error) {
	current, ok := f.proposals[proposal.ID]
	if !ok || !f.updateOK || current.Status != fromStatus {
		return false, nil
	}
	copied := *proposal
	copied.Version = current.Version + 1
	f.proposals[proposal.ID] = &copied
	return true, nil
}

func (f *fakeRepo) GetVulnerability(context.Context, string) (*models.Vulnerability, error) {
	if f.finding == nil {
		return nil, ErrNotFound
	}
	copied := *f.finding
	return &copied, nil
}

func (f *fakeRepo) GetShieldSite(context.Context, string) (*models.ShieldSite, error) {
	return f.site, nil
}

func (f *fakeRepo) CreateReplaySamples(_ context.Context, samples []*models.LoopReplaySample) (int, error) {
	return len(samples), nil
}

func (f *fakeRepo) ListReplaySamples(_ context.Context, _ string, kind, _ string, limit int) ([]*models.LoopReplaySample, error) {
	source := f.businessSamples
	if kind == models.LoopSampleAttack {
		source = f.attackSamples
	}
	if limit > 0 && len(source) > limit {
		return source[:limit], nil
	}
	return source, nil
}

func (f *fakeRepo) CountReplaySamples(context.Context, string, string, string) (int, error) {
	return len(f.attackSamples), nil
}

func (f *fakeRepo) ListRecentShieldPassPaths(context.Context, string, int) ([]*models.LoopReplaySample, error) {
	return nil, nil
}

func (f *fakeRepo) CreateLoopReplayRun(_ context.Context, run *models.LoopReplayRun) error {
	copied := *run
	f.runs[run.ID] = &copied
	f.runOrder = append(f.runOrder, &copied)
	return nil
}

func (f *fakeRepo) UpdateLoopReplayRun(_ context.Context, run *models.LoopReplayRun) error {
	copied := *run
	f.runs[run.ID] = &copied
	for index, existing := range f.runOrder {
		if existing.ID == run.ID {
			f.runOrder[index] = &copied
		}
	}
	return nil
}

func (f *fakeRepo) GetLoopReplayRun(_ context.Context, id string) (*models.LoopReplayRun, error) {
	run, ok := f.runs[id]
	if !ok {
		return nil, ErrNotFound
	}
	copied := *run
	return &copied, nil
}

func (f *fakeRepo) ListLoopReplayRuns(context.Context, string, int) ([]*models.LoopReplayRun, error) {
	items := make([]*models.LoopReplayRun, 0, len(f.runOrder))
	for index := len(f.runOrder) - 1; index >= 0; index-- {
		copied := *f.runOrder[index]
		items = append(items, &copied)
	}
	return items, nil
}

func (f *fakeRepo) ProposalCountsByCWE(context.Context) ([]models.ProposalCWECount, error) {
	return f.proposalCounts, nil
}

func (f *fakeRepo) ReplayAggregatesByCWE(context.Context, time.Time) ([]models.ReplayCWEAgg, error) {
	return f.replayAggs, nil
}

func (f *fakeRepo) SiteLoopSummaries(context.Context) ([]models.SiteLoopSummary, error) {
	return f.siteSummaries, nil
}

// TestCreateCompilesImmediately 验证创建即编译，成功进入 compiled。
func TestCreateCompilesImmediately(t *testing.T) {
	repo := newFakeRepo(t)
	service := New(repo)
	proposal, err := service.Create(context.Background(), CreateInput{
		FindingID: repo.finding.ID, SiteID: repo.site.ID,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if proposal.Status != models.ProposalCompiled || !proposal.Diagnosis.OK {
		t.Fatalf("proposal = %#v", proposal)
	}
	if proposal.RuleID != 990100 || proposal.RuleDiff == "" {
		t.Fatalf("rule metadata = %#v", proposal)
	}
}

// TestCreateRejectsFalsePositive 验证误报发现不生成提案。
func TestCreateRejectsFalsePositive(t *testing.T) {
	repo := newFakeRepo(t)
	repo.finding.Status = "false_positive"
	_, err := New(repo).Create(context.Background(), CreateInput{
		FindingID: repo.finding.ID, SiteID: repo.site.ID,
	})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
}

// TestCompileFailureFallsBackToDraft 验证编译失败回退 draft 并保留诊断。
func TestCompileFailureFallsBackToDraft(t *testing.T) {
	repo := newFakeRepo(t)
	service := New(repo)
	created, err := service.Create(context.Background(), CreateInput{
		FindingID: repo.finding.ID, SiteID: repo.site.ID,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	stored := repo.proposals[created.ID]
	stored.RuleText = `SecRule NOT_A_COLLECTION:x "@rx a" "id:990100,phase:2,pass"`

	proposal, err := service.Compile(context.Background(), created.ID)
	if !errors.Is(err, ErrCompileFailed) {
		t.Fatalf("err = %v", err)
	}
	if proposal.Status != models.ProposalDraft || proposal.Diagnosis.OK {
		t.Fatalf("proposal = %#v", proposal)
	}
	if len(proposal.Diagnosis.Errors) == 0 {
		t.Fatal("diagnosis errors missing")
	}
}

// TestRejectGuards 验证驳回状态守卫与并发冲突。
func TestRejectGuards(t *testing.T) {
	repo := newFakeRepo(t)
	service := New(repo)
	created, err := service.Create(context.Background(), CreateInput{
		FindingID: repo.finding.ID, SiteID: repo.site.ID,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	rejected, err := service.Reject(context.Background(), created.ID, "路径阈值已由策略覆盖")
	if err != nil {
		t.Fatalf("reject: %v", err)
	}
	if rejected.Status != models.ProposalRejected {
		t.Fatalf("status = %q", rejected.Status)
	}
	if reason, _ := rejected.Sample["rejection_reason"].(string); reason == "" {
		t.Fatalf("sample = %#v", rejected.Sample)
	}

	other, err := service.Create(context.Background(), CreateInput{
		FindingID: repo.finding.ID, SiteID: repo.site.ID,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	repo.proposals[other.ID].Status = models.ProposalObserve
	if _, err := service.Reject(context.Background(), other.ID, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("err = %v", err)
	}

	third, err := service.Create(context.Background(), CreateInput{
		FindingID: repo.finding.ID, SiteID: repo.site.ID,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	repo.updateOK = false
	if _, err := service.Compile(context.Background(), third.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("err = %v", err)
	}
}

// TestReplayRejectsMissingVerifiedHostname 验证站点缺少已验证域名时回放前置条件失败。
func TestReplayRejectsMissingVerifiedHostname(t *testing.T) {
	repo := newFakeRepo(t)
	repo.site.Hostnames = []models.ShieldHostname{{Hostname: "app.test", SiteID: repo.site.ID}}
	service := New(repo)
	service.SetReplayTarget("http://127.0.0.1:8088", "replay-token")

	created, err := service.Create(context.Background(), CreateInput{
		FindingID: repo.finding.ID, SiteID: repo.site.ID,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := service.Replay(context.Background(), created.ID, ReplayOptions{}); !errors.Is(err, ErrReplayNotReady) {
		t.Fatalf("err = %v, want ErrReplayNotReady", err)
	}
}
