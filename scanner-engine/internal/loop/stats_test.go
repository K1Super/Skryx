package loop

import (
	"context"
	"math"
	"testing"

	"skryx/scanner/models"
)

// TestCoverageStats 验证覆盖率、有效率与分漏洞类聚合口径。
func TestCoverageStats(t *testing.T) {
	repo := newFakeRepo(t)
	service := New(repo)
	repo.proposalCounts = []models.ProposalCWECount{
		{CWE: "CWE-89", Total: 2, Observe: 1, Active: 1},
		{CWE: "CWE-943", Total: 1, Rejected: 1},
	}
	repo.replayAggs = []models.ReplayCWEAgg{
		{CWE: "CWE-89", Runs: 3, Passed: 2, Failed: 1,
			AttackTotal: 300, AttackBlocked: 291, BusinessTotal: 1500, BusinessBlocked: 1},
	}
	repo.siteSummaries = []models.SiteLoopSummary{{
		SiteID: repo.site.ID, SiteName: "app", Proposals: 3, Active: 1,
		AttackSamples: 120, BusinessSamples: 600,
	}}

	stats, err := service.Stats(context.Background(), 30)
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	total := len(SupportedCWEs())
	if stats.Protection.Covered != 1 || stats.Protection.Total != total {
		t.Fatalf("protection = %#v, supported = %d", stats.Protection, total)
	}
	if stats.Verification.Covered != 4 || stats.Verification.Total != total {
		t.Fatalf("verification = %#v", stats.Verification)
	}
	if math.Abs(stats.EffectiveRate-291.0/300.0) > 1e-9 {
		t.Fatalf("effective rate = %f", stats.EffectiveRate)
	}
	if math.Abs(stats.FalsePositiveRate-1.0/1500.0) > 1e-9 {
		t.Fatalf("false positive rate = %f", stats.FalsePositiveRate)
	}
	if stats.ProposalTotal != 3 || stats.ProposalsByStatus["active"] != 1 ||
		stats.ProposalsByStatus["observe"] != 1 || stats.ProposalsByStatus["rejected"] != 1 {
		t.Fatalf("proposals = %#v", stats.ProposalsByStatus)
	}
	if stats.Replay.Runs != 3 || stats.Replay.Passed != 2 || stats.Replay.Failed != 1 ||
		stats.Replay.AttackBlocked != 291 {
		t.Fatalf("replay = %#v", stats.Replay)
	}
	if len(stats.BySite) != 1 || stats.BySite[0].AttackSamples != 120 {
		t.Fatalf("by site = %#v", stats.BySite)
	}
	if len(stats.ByCWE) != total {
		t.Fatalf("by cwe length = %d", len(stats.ByCWE))
	}
	var sqli, nosql *models.LoopCWEStat
	for index := range stats.ByCWE {
		switch stats.ByCWE[index].CWE {
		case "CWE-89":
			sqli = &stats.ByCWE[index]
		case "CWE-943":
			nosql = &stats.ByCWE[index]
		}
	}
	if sqli == nil || nosql == nil {
		t.Fatalf("by cwe = %#v", stats.ByCWE)
	}
	if !sqli.Covered || sqli.Proposals != 2 || sqli.Observe != 1 || sqli.Active != 1 || sqli.Replays != 3 {
		t.Fatalf("sqli = %#v", sqli)
	}
	if math.Abs(sqli.BlockRate-291.0/300.0) > 1e-9 {
		t.Fatalf("sqli block rate = %f", sqli.BlockRate)
	}
	if nosql.Covered || nosql.Verifiable || nosql.Proposals != 1 {
		t.Fatalf("nosql = %#v", nosql)
	}
}

// TestStatsDaysClamp 验证统计窗口的默认值与上限。
func TestStatsDaysClamp(t *testing.T) {
	repo := newFakeRepo(t)
	service := New(repo)
	stats, err := service.Stats(context.Background(), 0)
	if err != nil || stats.Days != defaultStatsDays {
		t.Fatalf("days = %d, err = %v", stats.Days, err)
	}
	stats, err = service.Stats(context.Background(), 1000)
	if err != nil || stats.Days != maxStatsDays {
		t.Fatalf("days = %d, err = %v", stats.Days, err)
	}
}
