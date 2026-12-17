package store

import (
	"context"
	"encoding/json"
	"fmt"

	"skryx/scanner/models"
)

func (s *Store) CreateAsset(ctx context.Context, asset *models.Asset) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO scanner.assets (id, kind, value, normalized, environment, tags)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		asset.ID, asset.Kind, asset.Value, asset.Normalized, asset.Environment, asset.Tags)
	return err
}

func (s *Store) GetAsset(ctx context.Context, id string) (*models.Asset, error) {
	asset := &models.Asset{}
	err := s.pool.QueryRow(ctx,
		`SELECT id, kind, value, normalized, environment, tags, created_at
		 FROM scanner.assets WHERE id = $1`, id).
		Scan(&asset.ID, &asset.Kind, &asset.Value, &asset.Normalized, &asset.Environment, &asset.Tags, &asset.CreatedAt)
	if err != nil {
		return nil, err
	}
	return asset, nil
}

func (s *Store) ListAssets(ctx context.Context, limit, offset int) ([]*models.Asset, int, error) {
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM scanner.assets`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.pool.Query(ctx,
		`SELECT id, kind, value, normalized, environment, tags, created_at
		 FROM scanner.assets ORDER BY created_at DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	assets := make([]*models.Asset, 0)
	for rows.Next() {
		asset := &models.Asset{}
		if err := rows.Scan(&asset.ID, &asset.Kind, &asset.Value, &asset.Normalized,
			&asset.Environment, &asset.Tags, &asset.CreatedAt); err != nil {
			return nil, 0, err
		}
		assets = append(assets, asset)
	}
	return assets, total, rows.Err()
}

func (s *Store) CreateAuthorization(ctx context.Context, auth *models.Authorization) error {
	scope, err := json.Marshal(auth.Scope)
	if err != nil {
		return fmt.Errorf("序列化授权范围失败: %w", err)
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO scanner.authorizations
			(id, asset_id, scope, allowed_cidrs, not_before, not_after, approved_by, document_ref, status)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		auth.ID, auth.AssetID, scope, auth.AllowedCIDRs, auth.NotBefore, auth.NotAfter,
		auth.ApprovedBy, auth.DocumentRef, auth.Status)
	return err
}

const authorizationSelect = `a.id, a.asset_id, s.value, a.scope, a.allowed_cidrs,
	a.not_before, a.not_after, a.approved_by, a.document_ref, a.status, a.created_at
	FROM scanner.authorizations a
	JOIN scanner.assets s ON s.id = a.asset_id`

func (s *Store) GetAuthorization(ctx context.Context, id string) (*models.Authorization, error) {
	return scanAuthorization(s.pool.QueryRow(ctx,
		`SELECT `+authorizationSelect+` WHERE a.id = $1`, id))
}

func (s *Store) ListAuthorizations(ctx context.Context, status string, limit, offset int) ([]*models.Authorization, int, error) {
	where := ""
	args := []any{}
	if status != "" {
		where = " WHERE a.status = $1"
		args = append(args, status)
	}
	var total int
	countQuery := `SELECT count(*) FROM scanner.authorizations a` + where
	if err := s.pool.QueryRow(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT ` + authorizationSelect + where + ` ORDER BY a.created_at DESC`
	args = append(args, limit, offset)
	query += fmt.Sprintf(` LIMIT $%d OFFSET $%d`, len(args)-1, len(args))
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items := make([]*models.Authorization, 0)
	for rows.Next() {
		auth, err := scanAuthorization(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, auth)
	}
	return items, total, rows.Err()
}

func scanAuthorization(row rowScanner) (*models.Authorization, error) {
	auth := &models.Authorization{}
	var scope []byte
	err := row.Scan(&auth.ID, &auth.AssetID, &auth.AssetValue, &scope, &auth.AllowedCIDRs,
		&auth.NotBefore, &auth.NotAfter, &auth.ApprovedBy, &auth.DocumentRef, &auth.Status, &auth.CreatedAt)
	if err != nil {
		return nil, err
	}
	auth.Scope = map[string]interface{}{}
	if len(scope) > 0 {
		_ = json.Unmarshal(scope, &auth.Scope)
	}
	return auth, nil
}

func (s *Store) RevokeAuthorization(ctx context.Context, id string) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE scanner.authorizations SET status = 'revoked' WHERE id = $1 AND status = 'active'`, id)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ExpireAuthorizations 把已过有效期的授权标记为 expired，供启动对账与定时任务调用。
func (s *Store) ExpireAuthorizations(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE scanner.authorizations SET status = 'expired'
		 WHERE status = 'active' AND not_after <= now()`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// CreateApproval 创建一次性确认记录。
func (s *Store) CreateApproval(ctx context.Context, approval *models.Approval) error {
	limits, err := json.Marshal(approval.Limits)
	if err != nil {
		return fmt.Errorf("序列化审批限制失败: %w", err)
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO scanner.approvals
			(id, subject_type, subject_id, action, scope_hash, limits, approved_by, expires_at, nonce, status)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		approval.ID, approval.SubjectType, approval.SubjectID, approval.Action, approval.ScopeHash,
		limits, approval.ApprovedBy, approval.ExpiresAt, approval.Nonce, approval.Status)
	return err
}

// ApproveApproval 标记审批已确认。
func (s *Store) ApproveApproval(ctx context.Context, id, approvedBy string) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE scanner.approvals
		 SET status = 'approved', approved_by = $2, approved_at = now()
		 WHERE id = $1 AND status = 'pending' AND expires_at > now()`, id, approvedBy)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ConsumeApproval 原子消费审批 nonce，并校验执行范围哈希与审批范围一致。
// 没有返回行即拒绝执行，防止双击、并发重放与“审批 A 执行 B”。
func (s *Store) ConsumeApproval(ctx context.Context, nonce string, scopeHash []byte) (*models.Approval, error) {
	approval := &models.Approval{}
	var limits []byte
	err := s.pool.QueryRow(ctx,
		`UPDATE scanner.approvals
		 SET used_at = now(), status = 'consumed'
		 WHERE nonce = $1 AND status = 'approved' AND used_at IS NULL AND expires_at > now()
		   AND scope_hash = $2
		 RETURNING id, subject_type, subject_id, action, limits, approved_by, approved_at, expires_at, used_at, status, created_at`,
		nonce, scopeHash).
		Scan(&approval.ID, &approval.SubjectType, &approval.SubjectID, &approval.Action, &limits,
			&approval.ApprovedBy, &approval.ApprovedAt, &approval.ExpiresAt, &approval.UsedAt,
			&approval.Status, &approval.CreatedAt)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(limits, &approval.Limits)
	return approval, nil
}
