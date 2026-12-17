package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"skryx/scanner/models"
)

// TestLoopProposalPersistence 验证提案创建、读取、分页与状态条件更新。
func TestLoopProposalPersistence(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	policy, err := st.EnsureDefaultShieldPolicy(ctx, uuid.NewString())
	if err != nil {
		t.Fatalf("default policy: %v", err)
	}
	site := &models.ShieldSite{
		ID: uuid.NewString(), Name: "loop-site", UpstreamURL: "http://127.0.0.1:9000",
		TLSMode: "off", PolicyID: policy.ID, Mode: "observe", FailMode: "open", Enabled: true,
		Hostnames: []models.ShieldHostname{{
			Hostname: "loop.test", SiteID: uuid.NewString(), VerificationToken: "tok", CreatedAt: time.Now(),
		}},
	}
	site.Hostnames[0].SiteID = site.ID
	if err := st.CreateShieldSite(ctx, site); err != nil {
		t.Fatalf("create site: %v", err)
	}

	ruleID, err := st.NextLoopRuleID(ctx)
	if err != nil {
		t.Fatalf("rule id: %v", err)
	}
	if ruleID != 990100 {
		t.Fatalf("rule id = %d, want 990100", ruleID)
	}

	proposal := &models.LoopProposal{
		ID: uuid.NewString(), FindingID: uuid.NewString(), SiteID: site.ID, PolicyID: policy.ID,
		Title: "CWE-89 SQL 注入防护提案", CWE: "CWE-89", Category: "injection",
		Strategy: models.ProposalStrategyCRSThreshold, Status: models.ProposalDraft, RuleID: ruleID,
		RuleText: `SecRule REQUEST_URI "@beginsWith /search" "id:990100,phase:1,pass,nolog,msg:'t'"`,
		Diagnosis: models.ProposalDiagnosis{
			OK: true, Errors: []models.ProposalDiagnostic{}, Warnings: []string{"阈值收紧"},
		},
		Sample: map[string]interface{}{"path": "/search"},
	}
	if err := st.CreateLoopProposal(ctx, proposal); err != nil {
		t.Fatalf("create proposal: %v", err)
	}

	loaded, err := st.GetLoopProposal(ctx, proposal.ID)
	if err != nil {
		t.Fatalf("get proposal: %v", err)
	}
	if !loaded.Diagnosis.OK || len(loaded.Diagnosis.Warnings) != 1 || loaded.Sample["path"] != "/search" {
		t.Fatalf("loaded = %#v", loaded)
	}
	if loaded.RuleID != 990100 || loaded.Version != 1 || loaded.Status != models.ProposalDraft {
		t.Fatalf("loaded metadata = %#v", loaded)
	}

	items, total, err := st.ListLoopProposals(ctx, models.ProposalDraft, site.ID, 10, 0)
	if err != nil || total != 1 || len(items) != 1 {
		t.Fatalf("list total=%d len=%d err=%v", total, len(items), err)
	}
	if items, _, _ := st.ListLoopProposals(ctx, models.ProposalActive, "", 10, 0); len(items) != 0 {
		t.Fatalf("status filter failed: %#v", items)
	}

	loaded.Status = models.ProposalCompiled
	loaded.CompiledAt = time.Now()
	ok, err := st.UpdateLoopProposal(ctx, loaded, models.ProposalDraft)
	if err != nil || !ok {
		t.Fatalf("update ok=%t err=%v", ok, err)
	}
	ok, err = st.UpdateLoopProposal(ctx, loaded, models.ProposalDraft)
	if err != nil {
		t.Fatalf("second update err = %v", err)
	}
	if ok {
		t.Fatal("stale status update must not succeed")
	}
	refreshed, err := st.GetLoopProposal(ctx, proposal.ID)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if refreshed.Status != models.ProposalCompiled || refreshed.Version != 2 {
		t.Fatalf("refreshed = %#v", refreshed)
	}
}
