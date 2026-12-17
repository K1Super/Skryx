package loop

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"skryx/scanner/models"
)

func sampleSet(kind string, count int) []*models.LoopReplaySample {
	items := make([]*models.LoopReplaySample, 0, count)
	for index := 0; index < count; index++ {
		items = append(items, &models.LoopReplaySample{
			ID: uuid.NewString(), Kind: kind, Method: http.MethodGet,
			Path: fmt.Sprintf("/%s/%d", kind, index),
		})
	}
	return items
}

func newReplayService(t *testing.T, handler http.HandlerFunc) (*Service, *fakeRepo) {
	t.Helper()
	repo := newFakeRepo(t)
	service := New(repo)
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	service.SetReplayTarget(server.URL, "replay-token")
	return service, repo
}

func createReplayProposal(t *testing.T, service *Service, repo *fakeRepo) *models.LoopProposal {
	t.Helper()
	proposal, err := service.Create(context.Background(), CreateInput{
		FindingID: repo.finding.ID, SiteID: repo.site.ID,
	})
	if err != nil {
		t.Fatalf("create proposal: %v", err)
	}
	return proposal
}

// TestReplayPassed 验证攻击样本全命中、业务样本零误报时判定通过。
func TestReplayPassed(t *testing.T) {
	service, repo := newReplayService(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Skryx-Replay") != "replay-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/attack/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	proposal := createReplayProposal(t, service, repo)
	repo.attackSamples = sampleSet(models.LoopSampleAttack, MinAttackSamples)
	repo.businessSamples = sampleSet(models.LoopSampleBusiness, MinBusinessSamples)

	run, err := service.Replay(context.Background(), proposal.ID, ReplayOptions{})
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if run.Status != models.LoopReplayPassed {
		t.Fatalf("status = %q, detail = %#v", run.Status, run.Detail)
	}
	if run.AttackTotal != MinAttackSamples || run.AttackBlocked != MinAttackSamples {
		t.Fatalf("attack = %d/%d", run.AttackBlocked, run.AttackTotal)
	}
	if run.BusinessBlocked != 0 || run.FalsePositiveRate != 0 {
		t.Fatalf("business = %d, rate = %f", run.BusinessBlocked, run.FalsePositiveRate)
	}
	if run.ProposalVersion != proposal.Version {
		t.Fatalf("proposal version = %d", run.ProposalVersion)
	}
}

// TestReplayFalsePositiveFails 验证业务样本误阻断超过 0.1% 时判定失败。
func TestReplayFalsePositiveFails(t *testing.T) {
	service, repo := newReplayService(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/attack/") || r.URL.Path == "/business/0" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	proposal := createReplayProposal(t, service, repo)
	repo.attackSamples = sampleSet(models.LoopSampleAttack, MinAttackSamples)
	repo.businessSamples = sampleSet(models.LoopSampleBusiness, MinBusinessSamples)

	run, err := service.Replay(context.Background(), proposal.ID, ReplayOptions{})
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if run.Status != models.LoopReplayFailed {
		t.Fatalf("status = %q", run.Status)
	}
	if run.FalsePositiveRate <= thresholdFalsePositive {
		t.Fatalf("false positive rate = %f", run.FalsePositiveRate)
	}
}

// TestReplayInconclusive 验证样本量不足时不得晋级。
func TestReplayInconclusive(t *testing.T) {
	service, repo := newReplayService(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})
	proposal := createReplayProposal(t, service, repo)
	repo.attackSamples = sampleSet(models.LoopSampleAttack, 10)
	repo.businessSamples = sampleSet(models.LoopSampleBusiness, 50)

	run, err := service.Replay(context.Background(), proposal.ID, ReplayOptions{})
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if run.Status != models.LoopReplayInconclusive {
		t.Fatalf("status = %q", run.Status)
	}
}

// TestReplayUnavailableTarget 验证未配置回放目标时拒绝执行。
func TestReplayUnavailableTarget(t *testing.T) {
	repo := newFakeRepo(t)
	service := New(repo)
	proposal := createReplayProposal(t, service, repo)
	if _, err := service.Replay(context.Background(), proposal.ID, ReplayOptions{}); !errors.Is(err, ErrReplayNotReady) {
		t.Fatalf("err = %v", err)
	}
}

// TestPromoteRequiresConsecutivePassed 验证晋级需要当前版本连续两次回放通过。
func TestPromoteRequiresConsecutivePassed(t *testing.T) {
	service, repo := newReplayService(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/attack/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	proposal := createReplayProposal(t, service, repo)
	deployed, err := service.Deploy(context.Background(), proposal.ID)
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}
	if deployed.Status != models.ProposalObserve {
		t.Fatalf("status = %q", deployed.Status)
	}

	if _, err := service.Promote(context.Background(), proposal.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("无回放时晋级必须拒绝: %v", err)
	}

	version := deployed.Version
	repo.runOrder = []*models.LoopReplayRun{
		{ID: uuid.NewString(), ProposalID: proposal.ID, ProposalVersion: version - 1, Status: models.LoopReplayPassed},
		{ID: uuid.NewString(), ProposalID: proposal.ID, ProposalVersion: version - 1, Status: models.LoopReplayPassed},
	}
	if _, err := service.Promote(context.Background(), proposal.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("旧版本回放不得晋级: %v", err)
	}

	repo.runOrder = []*models.LoopReplayRun{
		{ID: uuid.NewString(), ProposalID: proposal.ID, ProposalVersion: version, Status: models.LoopReplayPassed},
		{ID: uuid.NewString(), ProposalID: proposal.ID, ProposalVersion: version, Status: models.LoopReplayPassed},
	}
	promoted, err := service.Promote(context.Background(), proposal.ID)
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	if promoted.Status != models.ProposalActive {
		t.Fatalf("status = %q", promoted.Status)
	}

	retired, err := service.Retire(context.Background(), proposal.ID)
	if err != nil {
		t.Fatalf("retire: %v", err)
	}
	if retired.Status != models.ProposalRetired {
		t.Fatalf("status = %q", retired.Status)
	}
}

// TestImportSamplesValidation 验证样本导入的路径、方法与头部过滤。
func TestImportSamplesValidation(t *testing.T) {
	repo := newFakeRepo(t)
	service := New(repo)

	inserted, err := service.ImportSamples(context.Background(), repo.site.ID, []models.LoopReplaySample{
		{Kind: "attack", Method: "get", Path: "/search?q=1", Headers: map[string]string{
			"Host": "evil.test", "X-Skryx-Replay": "stolen", "X-Test": "1",
		}},
	})
	if err != nil || inserted != 1 {
		t.Fatalf("inserted=%d err=%v", inserted, err)
	}

	for _, input := range []models.LoopReplaySample{
		{Kind: "unknown", Method: "GET", Path: "/x"},
		{Kind: "attack", Method: "GET", Path: "x"},
		{Kind: "attack", Method: "GET", Path: "/x\r\nInjected: 1"},
	} {
		if _, err := service.ImportSamples(context.Background(), repo.site.ID, []models.LoopReplaySample{input}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("input %#v err = %v", input, err)
		}
	}
}
