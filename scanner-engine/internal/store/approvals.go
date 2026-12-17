package store

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5/pgtype"

	"skryx/scanner/models"
)

// GetApproval 读取单条审批记录。
func (s *Store) GetApproval(ctx context.Context, id string) (*models.Approval, error) {
	return scanApprovalRow(s.pool.QueryRow(ctx,
		`SELECT id, subject_type, subject_id, action, scope_hash, limits, approved_by, approved_at, expires_at,
		        nonce, used_at, status, created_at
		 FROM scanner.approvals WHERE id = $1`, id))
}

// ListApprovals 分页查询审批，status 为空表示全部。
func (s *Store) ListApprovals(ctx context.Context, status string, limit, offset int) ([]*models.Approval, int, error) {
	where := ""
	args := []any{}
	if status != "" {
		where = " WHERE status = $1"
		args = append(args, status)
	}
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM scanner.approvals`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	query := `SELECT id, subject_type, subject_id, action, scope_hash, limits, approved_by, approved_at, expires_at,
	                 nonce, used_at, status, created_at
	          FROM scanner.approvals` + where + ` ORDER BY created_at DESC`
	if len(args) > 0 {
		query += ` LIMIT $2 OFFSET $3`
	} else {
		query += ` LIMIT $1 OFFSET $2`
	}
	args = append(args, limit, offset)

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items := make([]*models.Approval, 0)
	for rows.Next() {
		approval, err := scanApprovalRow(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, approval)
	}
	return items, total, rows.Err()
}

// RevokeApproval 撤销尚未消费的审批。
func (s *Store) RevokeApproval(ctx context.Context, id string) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE scanner.approvals SET status = 'revoked'
		 WHERE id = $1 AND status IN ('pending', 'approved') AND used_at IS NULL`, id)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ExpireApprovals 把已过期但未消费的审批标记为 expired，供后台清理任务调用。
func (s *Store) ExpireApprovals(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE scanner.approvals SET status = 'expired'
		 WHERE status IN ('pending', 'approved') AND used_at IS NULL AND expires_at <= now()`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// scanApprovalRow 统一处理可空审批时间字段，避免 NULL 扫描失败。
func scanApprovalRow(row rowScanner) (*models.Approval, error) {
	approval := &models.Approval{}
	var limits []byte
	var approvedAt, usedAt pgtype.Timestamptz
	err := row.Scan(&approval.ID, &approval.SubjectType, &approval.SubjectID, &approval.Action, &approval.ScopeHash,
		&limits, &approval.ApprovedBy, &approvedAt, &approval.ExpiresAt, &approval.Nonce, &usedAt,
		&approval.Status, &approval.CreatedAt)
	if err != nil {
		return nil, err
	}
	if approvedAt.Valid {
		approval.ApprovedAt = approvedAt.Time
	}
	if usedAt.Valid {
		approval.UsedAt = usedAt.Time
	}
	_ = json.Unmarshal(limits, &approval.Limits)
	return approval, nil
}
