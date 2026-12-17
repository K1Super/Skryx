package store

import (
	"context"
	"time"

	"skryx/scanner/models"
)

// ProposalCountsByCWE 按 CWE 汇总提案状态，供闭环覆盖率计算。
func (s *Store) ProposalCountsByCWE(ctx context.Context) ([]models.ProposalCWECount, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT COALESCE(NULLIF(cwe, ''), 'CWE-UNKNOWN'),
		        count(*),
		        count(*) FILTER (WHERE status = 'draft'),
		        count(*) FILTER (WHERE status = 'compiled'),
		        count(*) FILTER (WHERE status = 'observe'),
		        count(*) FILTER (WHERE status = 'active'),
		        count(*) FILTER (WHERE status = 'retired'),
		        count(*) FILTER (WHERE status = 'rejected')
		 FROM shield.loop_proposals
		 GROUP BY 1 ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]models.ProposalCWECount, 0)
	for rows.Next() {
		item := models.ProposalCWECount{}
		if err := rows.Scan(&item.CWE, &item.Total, &item.Draft, &item.Compiled, &item.Observe,
			&item.Active, &item.Retired, &item.Rejected); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// ReplayAggregatesByCWE 汇总窗口内的回放结果；通过提案关联 CWE。
func (s *Store) ReplayAggregatesByCWE(ctx context.Context, since time.Time) ([]models.ReplayCWEAgg, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT COALESCE(NULLIF(p.cwe, ''), 'CWE-UNKNOWN'),
		        count(*),
		        count(*) FILTER (WHERE r.status = 'passed'),
		        count(*) FILTER (WHERE r.status = 'failed'),
		        count(*) FILTER (WHERE r.status = 'inconclusive'),
		        COALESCE(sum(r.attack_total), 0),
		        COALESCE(sum(r.attack_blocked), 0),
		        COALESCE(sum(r.business_total), 0),
		        COALESCE(sum(r.business_blocked), 0)
		 FROM shield.replay_runs r
		 JOIN shield.loop_proposals p ON p.id = r.proposal_id
		 WHERE r.created_at >= $1
		 GROUP BY 1 ORDER BY 1`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]models.ReplayCWEAgg, 0)
	for rows.Next() {
		item := models.ReplayCWEAgg{}
		if err := rows.Scan(&item.CWE, &item.Runs, &item.Passed, &item.Failed, &item.Inconclusive,
			&item.AttackTotal, &item.AttackBlocked, &item.BusinessTotal, &item.BusinessBlocked); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// SiteLoopSummaries 返回站点维度的提案与样本计数。
func (s *Store) SiteLoopSummaries(ctx context.Context) ([]models.SiteLoopSummary, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT s.id::text, s.name,
		        count(p.id),
		        count(p.id) FILTER (WHERE p.status = 'active'),
		        (SELECT count(*) FROM shield.replay_samples rs WHERE rs.site_id = s.id AND rs.kind = 'attack'),
		        (SELECT count(*) FROM shield.replay_samples rs WHERE rs.site_id = s.id AND rs.kind = 'business')
		 FROM shield.sites s
		 LEFT JOIN shield.loop_proposals p ON p.site_id = s.id
		 GROUP BY s.id, s.name
		 ORDER BY s.name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]models.SiteLoopSummary, 0)
	for rows.Next() {
		item := models.SiteLoopSummary{}
		if err := rows.Scan(&item.SiteID, &item.SiteName, &item.Proposals, &item.Active,
			&item.AttackSamples, &item.BusinessSamples); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
