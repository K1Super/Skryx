package store

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5/pgtype"

	"skryx/scanner/models"
)

// CreateVerification 创建验证记录；同一 finding 已有进行中记录时返回唯一约束错误。
func (s *Store) CreateVerification(ctx context.Context, verification *models.Verification) error {
	result, err := json.Marshal(verification.Result)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO scanner.verifications
			(id, finding_id, authz_id, class, verifier, status, result, started_at)
		 VALUES ($1, $2, NULLIF($3, '')::uuid, $4, $5, $6, $7, now())`,
		verification.ID, verification.FindingID, verification.AuthzID, verification.Class,
		verification.Verifier, verification.Status, result)
	return err
}

// FinishVerification 写入验证终态、结果与证据引用。
func (s *Store) FinishVerification(ctx context.Context, id, status string, result map[string]interface{}, errMsg, evidenceRef string) error {
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		`UPDATE scanner.verifications
		 SET status = $2, result = $3, error = $4, evidence_ref = NULLIF($5, '')::uuid, finished_at = now()
		 WHERE id = $1`, id, status, data, errMsg, evidenceRef)
	return err
}

// GetVerification 读取单条验证记录。
func (s *Store) GetVerification(ctx context.Context, id string) (*models.Verification, error) {
	return scanVerificationRow(s.pool.QueryRow(ctx, verificationSelect+` WHERE id = $1`, id))
}

// ListVerifications 按 finding 倒序列出验证历史。
func (s *Store) ListVerifications(ctx context.Context, findingID string, limit int) ([]*models.Verification, error) {
	rows, err := s.pool.Query(ctx,
		verificationSelect+` WHERE finding_id = $1 ORDER BY created_at DESC LIMIT $2`, findingID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]*models.Verification, 0)
	for rows.Next() {
		item, err := scanVerificationRow(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

const verificationSelect = `SELECT id, finding_id, COALESCE(authz_id::text, ''), class, verifier, status,
	result, error, COALESCE(evidence_ref::text, ''), started_at, finished_at, created_at
	FROM scanner.verifications`

func scanVerificationRow(row rowScanner) (*models.Verification, error) {
	item := &models.Verification{}
	var result []byte
	var startedAt, finishedAt pgtype.Timestamptz
	err := row.Scan(&item.ID, &item.FindingID, &item.AuthzID, &item.Class, &item.Verifier, &item.Status,
		&result, &item.Error, &item.EvidenceRef, &startedAt, &finishedAt, &item.CreatedAt)
	if err != nil {
		return nil, err
	}
	if startedAt.Valid {
		item.StartedAt = startedAt.Time
	}
	if finishedAt.Valid {
		item.FinishedAt = finishedAt.Time
	}
	_ = json.Unmarshal(result, &item.Result)
	if item.Result == nil {
		item.Result = map[string]interface{}{}
	}
	return item, nil
}

// GetFinding 读取验证与利用所需的 finding 字段子集。
func (s *Store) GetFinding(ctx context.Context, id string) (*models.Vulnerability, error) {
	finding := &models.Vulnerability{}
	err := s.pool.QueryRow(ctx,
		`SELECT id, task_id, COALESCE(authz_id::text, ''), COALESCE(asset_id::text, ''),
		        type, category, severity, url, method, parameter, payload, COALESCE(cwe_id, ''),
		        status, verification_state, exploit_state
		 FROM scanner.scan_results WHERE id = $1`, id).
		Scan(&finding.ID, &finding.TaskID, &finding.AuthzID, &finding.AssetID, &finding.Type, &finding.Category,
			&finding.Severity, &finding.URL, &finding.Method, &finding.Parameter, &finding.Payload,
			&finding.CWEID, &finding.Status, &finding.VerificationState, &finding.ExploitState)
	if err != nil {
		return nil, err
	}
	return finding, nil
}

// StartFindingVerification 把 finding 置为验证中；已关闭的 finding 不再进入验证。
func (s *Store) StartFindingVerification(ctx context.Context, findingID string) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE scanner.scan_results
		 SET status = 'verifying', verification_state = 'pending', status_updated_at = now()
		 WHERE id = $1 AND status IN ('new', 'verifying', 'verified')`, findingID)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// FinishFindingVerification 写入验证结论；失败时把验证中的 finding 退回 new。
func (s *Store) FinishFindingVerification(ctx context.Context, findingID string, verified bool) error {
	if verified {
		_, err := s.pool.Exec(ctx,
			`UPDATE scanner.scan_results
			 SET status = 'verified', verification_state = 'verified', status_updated_at = now()
			 WHERE id = $1 AND status IN ('new', 'verifying', 'verified')`, findingID)
		return err
	}
	_, err := s.pool.Exec(ctx,
		`UPDATE scanner.scan_results
		 SET verification_state = 'failed',
		     status = CASE WHEN status = 'verifying' THEN 'new' ELSE status END,
		     status_updated_at = now()
		 WHERE id = $1 AND status IN ('new', 'verifying', 'verified')`, findingID)
	return err
}
