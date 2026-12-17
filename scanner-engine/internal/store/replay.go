package store

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"skryx/scanner/models"
)

const replaySampleColumns = `id::text, site_id::text, kind, cwe, hostname, method, path, headers, body,
	source, requires_confirm, created_at`

const replayRunColumns = `id::text, proposal_id::text, site_id::text, proposal_version, status,
	attack_total, attack_blocked, business_total, business_blocked, block_rate, false_positive_rate,
	min_attack, min_business, threshold_block, threshold_fp, detail, started_at, finished_at, created_at`

// CreateReplaySamples 批量导入样本；同站点同类同方法同路径自动去重。
func (s *Store) CreateReplaySamples(ctx context.Context, samples []*models.LoopReplaySample) (int, error) {
	if len(samples) == 0 {
		return 0, nil
	}
	batch := &pgx.Batch{}
	for _, sample := range samples {
		headers, err := json.Marshal(sample.Headers)
		if err != nil {
			return 0, err
		}
		batch.Queue(
			`INSERT INTO shield.replay_samples
				(id, site_id, kind, cwe, hostname, method, path, headers, body, source, requires_confirm)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
			 ON CONFLICT (site_id, kind, method, path) DO NOTHING`,
			sample.ID, sample.SiteID, sample.Kind, sample.CWE, sample.Hostname, sample.Method,
			sample.Path, headers, sample.Body, sample.Source, sample.RequiresConfirm)
	}
	results := s.pool.SendBatch(ctx, batch)
	inserted := 0
	for range samples {
		tag, err := results.Exec()
		if err != nil {
			_ = results.Close()
			return inserted, err
		}
		inserted += int(tag.RowsAffected())
	}
	return inserted, results.Close()
}

// ListReplaySamples 返回站点样本；cwe 为空时不按漏洞类过滤。
func (s *Store) ListReplaySamples(ctx context.Context, siteID, kind, cwe string, limit int) ([]*models.LoopReplaySample, error) {
	if limit < 1 {
		limit = 500
	}
	if limit > 2000 {
		limit = 2000
	}
	rows, err := s.pool.Query(ctx,
		`SELECT `+replaySampleColumns+`
		 FROM shield.replay_samples
		 WHERE site_id = $1 AND kind = $2 AND ($3 = '' OR cwe = $3 OR cwe = '')
		 ORDER BY created_at ASC, id ASC LIMIT $4`, siteID, kind, cwe, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]*models.LoopReplaySample, 0, limit)
	for rows.Next() {
		sample, err := scanReplaySample(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, sample)
	}
	return items, rows.Err()
}

// CountReplaySamples 统计站点样本数量，供控制台展示样本是否满足回放门槛。
func (s *Store) CountReplaySamples(ctx context.Context, siteID, kind, cwe string) (int, error) {
	var attack, business int
	if err := s.pool.QueryRow(ctx,
		`SELECT
			count(*) FILTER (WHERE kind = 'attack' AND ($2 = '' OR cwe = $2 OR cwe = '')),
			count(*) FILTER (WHERE kind = 'business')
		 FROM shield.replay_samples WHERE site_id = $1`, siteID, cwe).Scan(&attack, &business); err != nil {
		return 0, err
	}
	if kind == models.LoopSampleAttack {
		return attack, nil
	}
	return business, nil
}

// ListRecentShieldPassPaths 从防护事件中抽取最近通过请求的 method/path，作为业务样本来源。
func (s *Store) ListRecentShieldPassPaths(ctx context.Context, siteID string, limit int) ([]*models.LoopReplaySample, error) {
	if limit < 1 {
		limit = 500
	}
	rows, err := s.pool.Query(ctx,
		`SELECT method, path FROM (
			SELECT DISTINCT ON (method, path) method, path, occurred_at
			FROM shield.events
			WHERE site_id = $1 AND action = 'pass' AND occurred_at > now() - interval '7 days'
			  AND method IN ('GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE')
			ORDER BY method, path, occurred_at DESC
		 ) sampled ORDER BY occurred_at DESC LIMIT $2`, siteID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]*models.LoopReplaySample, 0, limit)
	for rows.Next() {
		sample := &models.LoopReplaySample{SiteID: siteID, Kind: models.LoopSampleBusiness, Source: "events"}
		if err := rows.Scan(&sample.Method, &sample.Path); err != nil {
			return nil, err
		}
		items = append(items, sample)
	}
	return items, rows.Err()
}

// CreateLoopReplayRun 写入闭环回放运行记录。
func (s *Store) CreateLoopReplayRun(ctx context.Context, run *models.LoopReplayRun) error {
	detail, err := json.Marshal(run.Detail)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO shield.replay_runs
			(id, proposal_id, site_id, proposal_version, status, attack_total, attack_blocked,
			 business_total, business_blocked, block_rate, false_positive_rate,
			 min_attack, min_business, threshold_block, threshold_fp, detail, started_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
		run.ID, run.ProposalID, run.SiteID, run.ProposalVersion, run.Status,
		run.AttackTotal, run.AttackBlocked, run.BusinessTotal, run.BusinessBlocked,
		run.BlockRate, run.FalsePositiveRate, run.MinAttack, run.MinBusiness,
		run.ThresholdBlock, run.ThresholdFP, detail, run.StartedAt)
	return err
}

// UpdateLoopReplayRun 更新闭环回放状态与统计。
func (s *Store) UpdateLoopReplayRun(ctx context.Context, run *models.LoopReplayRun) error {
	detail, err := json.Marshal(run.Detail)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		`UPDATE shield.replay_runs
		 SET status=$2, attack_total=$3, attack_blocked=$4, business_total=$5, business_blocked=$6,
		     block_rate=$7, false_positive_rate=$8, detail=$9, finished_at=now()
		 WHERE id=$1`,
		run.ID, run.Status, run.AttackTotal, run.AttackBlocked, run.BusinessTotal, run.BusinessBlocked,
		run.BlockRate, run.FalsePositiveRate, detail)
	return err
}

// GetLoopReplayRun 按 ID 读取闭环回放记录。
func (s *Store) GetLoopReplayRun(ctx context.Context, id string) (*models.LoopReplayRun, error) {
	return scanReplayRun(s.pool.QueryRow(ctx,
		`SELECT `+replayRunColumns+` FROM shield.replay_runs WHERE id = $1`, id))
}

// ListLoopReplayRuns 返回提案的闭环回放历史，最新在前。
func (s *Store) ListLoopReplayRuns(ctx context.Context, proposalID string, limit int) ([]*models.LoopReplayRun, error) {
	if limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx,
		`SELECT `+replayRunColumns+`
		 FROM shield.replay_runs WHERE proposal_id = $1
		 ORDER BY created_at DESC, id DESC LIMIT $2`, proposalID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]*models.LoopReplayRun, 0, limit)
	for rows.Next() {
		run, err := scanReplayRun(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, run)
	}
	return items, rows.Err()
}

// ListDeployedProposalPatches 返回处于 observe/active 的提案规则，供数据面注入。
func (s *Store) ListDeployedProposalPatches(ctx context.Context) ([]models.ShieldPatch, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT site_id::text, id::text, rule_id, rule_text, status
		 FROM shield.loop_proposals
		 WHERE status IN ('observe', 'active')
		 ORDER BY rule_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	patches := make([]models.ShieldPatch, 0)
	for rows.Next() {
		patch := models.ShieldPatch{}
		if err := rows.Scan(&patch.SiteID, &patch.ProposalID, &patch.RuleID, &patch.RuleText, &patch.Status); err != nil {
			return nil, err
		}
		patches = append(patches, patch)
	}
	return patches, rows.Err()
}

// AttachProposalPatches 按站点把闭环规则挂到路由快照；补丁只影响所属站点。
func (s *Store) AttachProposalPatches(ctx context.Context, routes []*models.ShieldRoute) error {
	patches, err := s.ListDeployedProposalPatches(ctx)
	if err != nil {
		return err
	}
	if len(patches) == 0 {
		return nil
	}
	bySite := make(map[string][]models.ShieldPatch, len(routes))
	for _, patch := range patches {
		bySite[patch.SiteID] = append(bySite[patch.SiteID], patch)
	}
	for _, route := range routes {
		route.Patches = bySite[route.SiteID]
	}
	return nil
}

func scanReplaySample(row rowScanner) (*models.LoopReplaySample, error) {
	sample := &models.LoopReplaySample{}
	var headers []byte
	if err := row.Scan(&sample.ID, &sample.SiteID, &sample.Kind, &sample.CWE, &sample.Hostname,
		&sample.Method, &sample.Path, &headers, &sample.Body, &sample.Source,
		&sample.RequiresConfirm, &sample.CreatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(headers, &sample.Headers)
	if sample.Headers == nil {
		sample.Headers = map[string]string{}
	}
	return sample, nil
}

func scanReplayRun(row rowScanner) (*models.LoopReplayRun, error) {
	run := &models.LoopReplayRun{}
	var detail []byte
	var finishedAt pgtype.Timestamptz
	if err := row.Scan(&run.ID, &run.ProposalID, &run.SiteID, &run.ProposalVersion, &run.Status,
		&run.AttackTotal, &run.AttackBlocked, &run.BusinessTotal, &run.BusinessBlocked,
		&run.BlockRate, &run.FalsePositiveRate, &run.MinAttack, &run.MinBusiness,
		&run.ThresholdBlock, &run.ThresholdFP, &detail, &run.StartedAt, &finishedAt,
		&run.CreatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(detail, &run.Detail)
	if run.Detail == nil {
		run.Detail = map[string]interface{}{}
	}
	if finishedAt.Valid {
		run.FinishedAt = finishedAt.Time
	}
	return run, nil
}
