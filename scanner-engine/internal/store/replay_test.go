package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"skryx/scanner/models"
)

// TestLoopReplayPersistence 验证样本去重、计数、事件来源、回放记录与补丁附加。
func TestLoopReplayPersistence(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	policy, err := st.EnsureDefaultShieldPolicy(ctx, uuid.NewString())
	if err != nil {
		t.Fatalf("default policy: %v", err)
	}
	site := &models.ShieldSite{
		ID: uuid.NewString(), Name: "replay-site", UpstreamURL: "http://127.0.0.1:9000",
		TLSMode: "off", PolicyID: policy.ID, Mode: "observe", FailMode: "open", Enabled: true,
		Hostnames: []models.ShieldHostname{{
			Hostname: "replay.test", SiteID: uuid.NewString(), VerificationToken: "tok",
			VerifiedAt: time.Now(), CreatedAt: time.Now(),
		}},
	}
	site.Hostnames[0].SiteID = site.ID
	if err := st.CreateShieldSite(ctx, site); err != nil {
		t.Fatalf("create site: %v", err)
	}
	if _, err := st.MarkShieldHostnameChecked(ctx, "replay.test", true, ""); err != nil {
		t.Fatalf("verify hostname: %v", err)
	}

	ruleID, err := st.NextLoopRuleID(ctx)
	if err != nil {
		t.Fatalf("rule id: %v", err)
	}
	proposal := &models.LoopProposal{
		ID: uuid.NewString(), FindingID: uuid.NewString(), SiteID: site.ID, PolicyID: policy.ID,
		Title: "CWE-89 提案", CWE: "CWE-89", Strategy: models.ProposalStrategyCRSThreshold,
		Status: models.ProposalCompiled, RuleID: ruleID,
		RuleText:  `SecRule REQUEST_URI "@beginsWith /search" "id:990100,phase:1,pass,nolog,msg:'t'"`,
		Diagnosis: models.ProposalDiagnosis{OK: true},
	}
	if err := st.CreateLoopProposal(ctx, proposal); err != nil {
		t.Fatalf("create proposal: %v", err)
	}
	proposal.Status = models.ProposalObserve
	proposal.DeployedAt = time.Now()
	if updated, err := st.UpdateLoopProposal(ctx, proposal, models.ProposalCompiled); err != nil || !updated {
		t.Fatalf("deploy proposal: updated=%t err=%v", updated, err)
	}

	patches, err := st.ListDeployedProposalPatches(ctx)
	if err != nil || len(patches) != 1 || patches[0].RuleID != ruleID {
		t.Fatalf("patches = %#v, err = %v", patches, err)
	}
	routes, err := st.ListShieldRoutes(ctx)
	if err != nil {
		t.Fatalf("routes: %v", err)
	}
	if len(routes) != 1 || len(routes[0].Patches) != 1 || routes[0].Patches[0].ProposalID != proposal.ID {
		t.Fatalf("routes = %#v", routes)
	}

	samples := []*models.LoopReplaySample{
		{ID: uuid.NewString(), SiteID: site.ID, Kind: models.LoopSampleAttack, CWE: "CWE-89",
			Method: "GET", Path: "/search?q=1", Source: "manual"},
		{ID: uuid.NewString(), SiteID: site.ID, Kind: models.LoopSampleAttack, CWE: "CWE-89",
			Method: "GET", Path: "/search?q=1", Source: "manual"},
		{ID: uuid.NewString(), SiteID: site.ID, Kind: models.LoopSampleBusiness,
			Method: "GET", Path: "/home", Source: "manual"},
	}
	inserted, err := st.CreateReplaySamples(ctx, samples)
	if err != nil || inserted != 2 {
		t.Fatalf("inserted = %d, err = %v", inserted, err)
	}
	attack, err := st.CountReplaySamples(ctx, site.ID, models.LoopSampleAttack, "CWE-89")
	if err != nil || attack != 1 {
		t.Fatalf("attack count = %d, err = %v", attack, err)
	}
	business, err := st.CountReplaySamples(ctx, site.ID, models.LoopSampleBusiness, "")
	if err != nil || business != 1 {
		t.Fatalf("business count = %d, err = %v", business, err)
	}
	listed, err := st.ListReplaySamples(ctx, site.ID, models.LoopSampleAttack, "CWE-89", 10)
	if err != nil || len(listed) != 1 || listed[0].Headers == nil {
		t.Fatalf("samples = %#v, err = %v", listed, err)
	}

	for _, path := range []string{"/home", "/about", "/home"} {
		if _, err := st.Pool().Exec(ctx,
			`INSERT INTO shield.events (id, occurred_at, site_id, method, path, action)
			 VALUES ($1, now(), $2, 'GET', $3, 'pass')`,
			uuid.NewString(), site.ID, path); err != nil {
			t.Fatalf("insert event: %v", err)
		}
	}
	fromEvents, err := st.ListRecentShieldPassPaths(ctx, site.ID, 10)
	if err != nil || len(fromEvents) != 2 {
		t.Fatalf("events samples = %#v, err = %v", fromEvents, err)
	}

	run := &models.LoopReplayRun{
		ID: uuid.NewString(), ProposalID: proposal.ID, SiteID: site.ID, ProposalVersion: 1,
		Status: models.LoopReplayRunning, MinAttack: 1, MinBusiness: 1,
		ThresholdBlock: 0.95, ThresholdFP: 0.001, StartedAt: time.Now(),
		Detail: map[string]interface{}{"hostname": "replay.test"},
	}
	if err := st.CreateLoopReplayRun(ctx, run); err != nil {
		t.Fatalf("create run: %v", err)
	}
	run.Status = models.LoopReplayPassed
	run.AttackTotal, run.AttackBlocked = 100, 100
	run.BusinessTotal, run.BusinessBlocked = 500, 0
	run.BlockRate, run.FalsePositiveRate = 1, 0
	if err := st.UpdateLoopReplayRun(ctx, run); err != nil {
		t.Fatalf("update run: %v", err)
	}
	loaded, err := st.GetLoopReplayRun(ctx, run.ID)
	if err != nil || loaded.Status != models.LoopReplayPassed || loaded.FinishedAt.IsZero() {
		t.Fatalf("run = %#v, err = %v", loaded, err)
	}
	if loaded.Detail["hostname"] != "replay.test" {
		t.Fatalf("detail = %#v", loaded.Detail)
	}
	runs, err := st.ListLoopReplayRuns(ctx, proposal.ID, 10)
	if err != nil || len(runs) != 1 {
		t.Fatalf("runs = %#v, err = %v", runs, err)
	}

	counts, err := st.ProposalCountsByCWE(ctx)
	if err != nil || len(counts) != 1 || counts[0].CWE != "CWE-89" || counts[0].Observe != 1 {
		t.Fatalf("proposal counts = %#v, err = %v", counts, err)
	}
	aggs, err := st.ReplayAggregatesByCWE(ctx, time.Now().Add(-time.Hour))
	if err != nil || len(aggs) != 1 || aggs[0].Passed != 1 || aggs[0].AttackBlocked != 100 {
		t.Fatalf("replay aggs = %#v, err = %v", aggs, err)
	}
	siteSummaries, err := st.SiteLoopSummaries(ctx)
	if err != nil || len(siteSummaries) != 1 || siteSummaries[0].SiteName != "replay-site" ||
		siteSummaries[0].Proposals != 1 || siteSummaries[0].AttackSamples != 1 {
		t.Fatalf("site summaries = %#v, err = %v", siteSummaries, err)
	}
}
