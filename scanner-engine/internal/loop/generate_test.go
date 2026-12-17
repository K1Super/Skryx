package loop

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"skryx/scanner/models"
)

func testSite(threshold int) *models.ShieldSite {
	return &models.ShieldSite{
		ID: uuid.NewString(), Name: "app", PolicyID: uuid.NewString(),
		Policy: &models.ShieldPolicy{ID: uuid.NewString(), InboundThreshold: threshold},
	}
}

// TestGenerateCRSThresholdProposal 验证 CRS 覆盖类生成路径阈值收紧规则并通过编译。
func TestGenerateCRSThresholdProposal(t *testing.T) {
	finding := &models.Vulnerability{
		ID: uuid.NewString(), URL: "https://app.test/search?q=1", Category: "injection",
		CWE: "CWE-89", Severity: "high", Parameter: "q",
	}
	proposal, err := generateProposal(finding, testSite(5), 990100, "")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if proposal.Strategy != models.ProposalStrategyCRSThreshold {
		t.Fatalf("strategy = %q", proposal.Strategy)
	}
	if !strings.Contains(proposal.RuleText, `@beginsWith /search`) {
		t.Fatalf("rule must scope to finding path: %s", proposal.RuleText)
	}
	if !strings.Contains(proposal.RuleText, "setvar:tx.inbound_anomaly_score_threshold=3") {
		t.Fatalf("threshold not tightened: %s", proposal.RuleText)
	}
	if !strings.Contains(proposal.RuleText, "tag:'skryx:proposal:"+proposal.ID+"'") {
		t.Fatalf("proposal tag missing: %s", proposal.RuleText)
	}
	if diagnosis := Diagnose(proposal.RuleText); !diagnosis.OK {
		t.Fatalf("generated rule must compile: %#v", diagnosis)
	}
}

// TestGenerateVirtualPatchProposal 验证非 CRS 覆盖类生成参数级虚拟补丁。
func TestGenerateVirtualPatchProposal(t *testing.T) {
	finding := &models.Vulnerability{
		ID: uuid.NewString(), URL: "/api/login", Category: "nosql",
		CWE: "CWE-943", Severity: "critical", Parameter: "username",
	}
	proposal, err := generateProposal(finding, testSite(5), 990101, "登录绕过防护")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if proposal.Strategy != models.ProposalStrategyVirtualPatch {
		t.Fatalf("strategy = %q", proposal.Strategy)
	}
	if !strings.Contains(proposal.RuleText, "ARGS:username") {
		t.Fatalf("parameter scope missing: %s", proposal.RuleText)
	}
	if !strings.Contains(proposal.RuleText, "deny,status:403") {
		t.Fatalf("virtual patch must default to deny: %s", proposal.RuleText)
	}
	if proposal.Title != "登录绕过防护" {
		t.Fatalf("title = %q", proposal.Title)
	}
	if diagnosis := Diagnose(proposal.RuleText); !diagnosis.OK {
		t.Fatalf("generated rule must compile: %#v", diagnosis)
	}
}

// TestGenerateRejectsUnsupportedCWE 验证未知漏洞类与非法输入被拒绝。
func TestGenerateRejectsUnsupportedCWE(t *testing.T) {
	finding := &models.Vulnerability{ID: uuid.NewString(), URL: "/x", CWE: "CWE-200"}
	if _, err := generateProposal(finding, testSite(5), 990102, ""); !errors.Is(err, ErrUnsupportedCWE) {
		t.Fatalf("err = %v", err)
	}
	missingCWE := &models.Vulnerability{ID: uuid.NewString(), URL: "/x"}
	if _, err := generateProposal(missingCWE, testSite(5), 990103, ""); !errors.Is(err, ErrUnsupportedCWE) {
		t.Fatalf("err = %v", err)
	}
}

// TestGenerateFallsBackToAllARGS 验证非法参数名不进入规则，回落为 ARGS 集合。
func TestGenerateFallsBackToAllARGS(t *testing.T) {
	finding := &models.Vulnerability{
		ID: uuid.NewString(), URL: "/api/search", CWE: "943", Parameter: "q\" onerror",
	}
	proposal, err := generateProposal(finding, testSite(5), 990104, "")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if strings.Contains(proposal.RuleText, "ARGS:q") {
		t.Fatalf("非法参数名不得进入规则: %s", proposal.RuleText)
	}
	if !strings.Contains(proposal.RuleText, "SecRule ARGS ") {
		t.Fatalf("rule must fall back to ARGS: %s", proposal.RuleText)
	}
}

// TestThresholdFloor 验证阈值收紧不会低于下限。
func TestThresholdFloor(t *testing.T) {
	finding := &models.Vulnerability{ID: uuid.NewString(), URL: "/a", CWE: "CWE-79"}
	proposal, err := generateProposal(finding, testSite(2), 990105, "")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if !strings.Contains(proposal.RuleText, "setvar:tx.inbound_anomaly_score_threshold=2") {
		t.Fatalf("threshold floor mismatch: %s", proposal.RuleText)
	}
}
