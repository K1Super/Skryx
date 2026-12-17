package store

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5/pgtype"

	"skryx/scanner/models"
)

const loopProposalColumns = `id::text, finding_id::text, site_id::text, policy_id::text, title, cwe, category,
	strategy, status, rule_id, rule_text, diagnosis, rule_diff, sample, version,
	compiled_at, deployed_at, activated_at, retired_at, created_at, updated_at`

const loopProposalFrom = ` FROM shield.loop_proposals`

// NextLoopRuleID 从事务序列分配提案规则 ID，范围 990100-990989。
func (s *Store) NextLoopRuleID(ctx context.Context) (int, error) {
	var id int
	if err := s.pool.QueryRow(ctx, `SELECT nextval('shield.loop_rule_id_seq')`).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

// CreateLoopProposal 写入提案草案。
func (s *Store) CreateLoopProposal(ctx context.Context, proposal *models.LoopProposal) error {
	diagnosis, err := json.Marshal(proposal.Diagnosis)
	if err != nil {
		return err
	}
	sample, err := json.Marshal(proposal.Sample)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO shield.loop_proposals
			(id, finding_id, site_id, policy_id, title, cwe, category, strategy, status,
			 rule_id, rule_text, diagnosis, rule_diff, sample)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		proposal.ID, proposal.FindingID, proposal.SiteID, proposal.PolicyID, proposal.Title,
		proposal.CWE, proposal.Category, proposal.Strategy, proposal.Status, proposal.RuleID,
		proposal.RuleText, diagnosis, proposal.RuleDiff, sample)
	return err
}

// GetLoopProposal 按 ID 读取提案。
func (s *Store) GetLoopProposal(ctx context.Context, id string) (*models.LoopProposal, error) {
	return scanLoopProposal(s.pool.QueryRow(ctx,
		`SELECT `+loopProposalColumns+loopProposalFrom+` WHERE id = $1`, id))
}

// ListLoopProposals 分页列出提案，支持状态与站点筛选。
func (s *Store) ListLoopProposals(ctx context.Context, status, siteID string, limit, offset int) ([]*models.LoopProposal, int, error) {
	if limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	where := " WHERE ($1 = '' OR status = $1) AND ($2 = '' OR site_id::text = $2)"
	var total int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM shield.loop_proposals`+where, status, siteID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.pool.Query(ctx,
		`SELECT `+loopProposalColumns+loopProposalFrom+where+
			` ORDER BY created_at DESC, id DESC LIMIT $3 OFFSET $4`, status, siteID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items := make([]*models.LoopProposal, 0, limit)
	for rows.Next() {
		proposal, err := scanLoopProposal(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, proposal)
	}
	return items, total, rows.Err()
}

// UpdateLoopProposal 以旧状态为条件更新提案，返回是否更新成功，避免并发迁移覆盖。
func (s *Store) UpdateLoopProposal(ctx context.Context, proposal *models.LoopProposal, fromStatus string) (bool, error) {
	diagnosis, err := json.Marshal(proposal.Diagnosis)
	if err != nil {
		return false, err
	}
	sample, err := json.Marshal(proposal.Sample)
	if err != nil {
		return false, err
	}
	tag, err := s.pool.Exec(ctx,
		`UPDATE shield.loop_proposals
		 SET title=$2, status=$3, rule_text=$4, diagnosis=$5, rule_diff=$6, sample=$7,
		     version=version+1, updated_at=now(),
		     compiled_at=COALESCE($8, compiled_at), deployed_at=COALESCE($9, deployed_at),
		     activated_at=COALESCE($10, activated_at), retired_at=COALESCE($11, retired_at)
		 WHERE id=$1 AND status=$12`,
		proposal.ID, proposal.Title, proposal.Status, proposal.RuleText, diagnosis, proposal.RuleDiff,
		sample, nullableTime(proposal.CompiledAt), nullableTime(proposal.DeployedAt),
		nullableTime(proposal.ActivatedAt), nullableTime(proposal.RetiredAt), fromStatus)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func scanLoopProposal(row rowScanner) (*models.LoopProposal, error) {
	proposal := &models.LoopProposal{}
	var diagnosis, sample []byte
	var compiledAt, deployedAt, activatedAt, retiredAt pgtype.Timestamptz
	if err := row.Scan(&proposal.ID, &proposal.FindingID, &proposal.SiteID, &proposal.PolicyID,
		&proposal.Title, &proposal.CWE, &proposal.Category, &proposal.Strategy, &proposal.Status,
		&proposal.RuleID, &proposal.RuleText, &diagnosis, &proposal.RuleDiff, &sample,
		&proposal.Version, &compiledAt, &deployedAt, &activatedAt, &retiredAt,
		&proposal.CreatedAt, &proposal.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(diagnosis, &proposal.Diagnosis)
	_ = json.Unmarshal(sample, &proposal.Sample)
	if proposal.Diagnosis.Errors == nil {
		proposal.Diagnosis.Errors = []models.ProposalDiagnostic{}
	}
	if proposal.Diagnosis.Warnings == nil {
		proposal.Diagnosis.Warnings = []string{}
	}
	if proposal.Sample == nil {
		proposal.Sample = map[string]interface{}{}
	}
	if compiledAt.Valid {
		proposal.CompiledAt = compiledAt.Time
	}
	if deployedAt.Valid {
		proposal.DeployedAt = deployedAt.Time
	}
	if activatedAt.Valid {
		proposal.ActivatedAt = activatedAt.Time
	}
	if retiredAt.Valid {
		proposal.RetiredAt = retiredAt.Time
	}
	return proposal, nil
}
