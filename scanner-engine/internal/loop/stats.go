package loop

import (
	"context"
	"fmt"
	"sort"

	"skryx/scanner/models"
)

const (
	defaultStatsDays = 30
	maxStatsDays     = 365
)

// verifiableCWE 与 verify 包已实现的验证器保持一致：SQLi/XSS/SSRF/RCE。
var verifiableCWE = map[int]struct{}{89: {}, 79: {}, 918: {}, 78: {}}

// Stats 计算闭环覆盖率报表：
// 防护覆盖率只统计通过回放并已 active 的规则所覆盖的漏洞类，不用规则条数充数。
func (s *Service) Stats(ctx context.Context, days int) (*models.LoopClosureStats, error) {
	if days < 1 {
		days = defaultStatsDays
	}
	if days > maxStatsDays {
		days = maxStatsDays
	}
	proposalCounts, err := s.repo.ProposalCountsByCWE(ctx)
	if err != nil {
		return nil, err
	}
	replayAggs, err := s.repo.ReplayAggregatesByCWE(ctx, s.now().AddDate(0, 0, -days))
	if err != nil {
		return nil, err
	}
	sites, err := s.repo.SiteLoopSummaries(ctx)
	if err != nil {
		return nil, err
	}

	stats := &models.LoopClosureStats{
		GeneratedAt:       s.now().UTC(),
		Days:              days,
		ProposalsByStatus: map[string]int{},
		BySite:            sites,
	}

	supported := SupportedCWEs()
	byCWE := make(map[string]*models.LoopCWEStat, len(supported))
	for _, number := range supported {
		label := fmt.Sprintf("CWE-%d", number)
		_, verifiable := verifiableCWE[number]
		byCWE[label] = &models.LoopCWEStat{
			CWE: label, Title: cweTitles[number], Verifiable: verifiable,
		}
	}

	for _, count := range proposalCounts {
		stat := ensureCWEStat(byCWE, count.CWE)
		stat.Proposals += count.Total
		stat.Active += count.Active
		stat.Observe += count.Observe
		stats.ProposalTotal += count.Total
		stats.ProposalsByStatus["draft"] += count.Draft
		stats.ProposalsByStatus["compiled"] += count.Compiled
		stats.ProposalsByStatus["observe"] += count.Observe
		stats.ProposalsByStatus["active"] += count.Active
		stats.ProposalsByStatus["retired"] += count.Retired
		stats.ProposalsByStatus["rejected"] += count.Rejected
	}

	for _, agg := range replayAggs {
		stat := ensureCWEStat(byCWE, agg.CWE)
		stat.Replays += agg.Runs
		stat.Passed += agg.Passed
		if agg.AttackTotal > 0 {
			stat.BlockRate = replayRatio(agg.AttackBlocked, agg.AttackTotal)
		}
		if agg.BusinessTotal > 0 {
			stat.FalsePositiveRate = replayRatio(agg.BusinessBlocked, agg.BusinessTotal)
		}
		stats.Replay.Runs += agg.Runs
		stats.Replay.Passed += agg.Passed
		stats.Replay.Failed += agg.Failed
		stats.Replay.Inconclusive += agg.Inconclusive
		stats.Replay.AttackTotal += agg.AttackTotal
		stats.Replay.AttackBlocked += agg.AttackBlocked
		stats.Replay.BusinessTotal += agg.BusinessTotal
		stats.Replay.BusinessBlocked += agg.BusinessBlocked
	}

	covered := 0
	for _, stat := range byCWE {
		stat.Covered = stat.Active > 0
		if stat.Covered {
			covered++
		}
	}
	total := len(supported)
	stats.Protection = models.CoverageRate{Covered: covered, Total: total, Rate: replayRatio(covered, total)}

	verifiableCount := 0
	for _, number := range supported {
		if _, ok := verifiableCWE[number]; ok {
			verifiableCount++
		}
	}
	stats.Verification = models.CoverageRate{
		Covered: verifiableCount, Total: total, Rate: replayRatio(verifiableCount, total),
	}
	stats.EffectiveRate = replayRatio(stats.Replay.AttackBlocked, stats.Replay.AttackTotal)
	stats.FalsePositiveRate = replayRatio(stats.Replay.BusinessBlocked, stats.Replay.BusinessTotal)

	items := make([]models.LoopCWEStat, 0, len(byCWE))
	for _, stat := range byCWE {
		items = append(items, *stat)
	}
	sort.Slice(items, func(left, right int) bool { return items[left].CWE < items[right].CWE })
	stats.ByCWE = items
	return stats, nil
}

func ensureCWEStat(stats map[string]*models.LoopCWEStat, cwe string) *models.LoopCWEStat {
	if cwe == "" {
		cwe = "CWE-UNKNOWN"
	}
	if stat, ok := stats[cwe]; ok {
		return stat
	}
	stat := &models.LoopCWEStat{CWE: cwe}
	stats[cwe] = stat
	return stat
}
