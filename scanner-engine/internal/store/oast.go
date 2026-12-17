package store

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"skryx/scanner/models"
)

// CreateOASTToken 写入带外验证令牌。
func (s *Store) CreateOASTToken(ctx context.Context, token *models.OASTToken) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO scanner.oast_tokens (token, finding_id, authz_id, status, expires_at)
		 VALUES ($1, NULLIF($2, '')::uuid, NULLIF($3, '')::uuid, $4, $5)`,
		token.Token, token.FindingID, token.AuthzID, token.Status, token.ExpiresAt)
	return err
}

// GetOASTToken 读取令牌，供收集器校验回调归属。
func (s *Store) GetOASTToken(ctx context.Context, token string) (*models.OASTToken, error) {
	item := &models.OASTToken{}
	err := s.pool.QueryRow(ctx,
		`SELECT token, COALESCE(finding_id::text, ''), COALESCE(authz_id::text, ''), status, created_at, expires_at
		 FROM scanner.oast_tokens WHERE token = $1`, token).
		Scan(&item.Token, &item.FindingID, &item.AuthzID, &item.Status, &item.CreatedAt, &item.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return item, nil
}

// RevokeOASTToken 撤销令牌，撤销后回调不再入库。
func (s *Store) RevokeOASTToken(ctx context.Context, token string) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE scanner.oast_tokens SET status = 'revoked' WHERE token = $1 AND status = 'active'`, token)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// InsertOASTInteraction 写入回调；同一令牌与指纹重复回调只记一次。
func (s *Store) InsertOASTInteraction(ctx context.Context, item *models.OASTInteraction) (bool, error) {
	detail, err := json.Marshal(item.Detail)
	if err != nil {
		return false, err
	}
	tag, err := s.pool.Exec(ctx,
		`INSERT INTO scanner.oast_interactions
			(id, token, finding_id, protocol, remote_addr, query_name, method, path, user_agent, detail,
			 fingerprint, occurred_at, received_at)
		 VALUES ($1, $2, NULLIF($3, '')::uuid, $4, NULLIF($5, '')::inet, $6, $7, $8, $9, $10,
		         $11, $12, now())
		 ON CONFLICT (token, fingerprint) DO NOTHING`,
		item.ID, item.Token, item.FindingID, item.Protocol, item.RemoteAddr, item.QueryName,
		item.Method, item.Path, item.UserAgent, detail, item.Fingerprint, item.OccurredAt)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// ListOASTInteractions 按接收时间倒序游标分页查询回调。
func (s *Store) ListOASTInteractions(ctx context.Context, token, findingID string, limit int, before time.Time, beforeID string) ([]*models.OASTInteraction, error) {
	query := `SELECT id, token, COALESCE(finding_id::text, ''), protocol, COALESCE(remote_addr::text, ''),
	                 query_name, method, path, user_agent, detail, occurred_at, received_at
	          FROM scanner.oast_interactions WHERE 1 = 1`
	args := []any{}
	if token != "" {
		args = append(args, token)
		query += ` AND token = $` + strconv.Itoa(len(args))
	}
	if findingID != "" {
		args = append(args, findingID)
		query += ` AND finding_id = $` + strconv.Itoa(len(args)) + `::uuid`
	}
	if !before.IsZero() && beforeID != "" {
		args = append(args, before, beforeID)
		query += ` AND (received_at, id) < ($` + strconv.Itoa(len(args)-1) + `, $` + strconv.Itoa(len(args)) + `::uuid)`
	}
	args = append(args, limit)
	query += ` ORDER BY received_at DESC, id DESC LIMIT $` + strconv.Itoa(len(args))

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]*models.OASTInteraction, 0)
	for rows.Next() {
		item := &models.OASTInteraction{}
		var detail []byte
		if err := rows.Scan(&item.ID, &item.Token, &item.FindingID, &item.Protocol, &item.RemoteAddr,
			&item.QueryName, &item.Method, &item.Path, &item.UserAgent, &detail,
			&item.OccurredAt, &item.ReceivedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(detail, &item.Detail)
		items = append(items, item)
	}
	return items, rows.Err()
}

// FirstOASTInteractionAfter 返回令牌在指定时间后的最早回调，验证器据此判定回连成功。
func (s *Store) FirstOASTInteractionAfter(ctx context.Context, token string, since time.Time) (*models.OASTInteraction, error) {
	item := &models.OASTInteraction{}
	var detail []byte
	err := s.pool.QueryRow(ctx,
		`SELECT id, token, COALESCE(finding_id::text, ''), protocol, COALESCE(remote_addr::text, ''),
		        query_name, method, path, user_agent, detail, occurred_at, received_at
		 FROM scanner.oast_interactions
		 WHERE token = $1 AND received_at >= $2
		 ORDER BY received_at ASC LIMIT 1`, token, since).
		Scan(&item.ID, &item.Token, &item.FindingID, &item.Protocol, &item.RemoteAddr,
			&item.QueryName, &item.Method, &item.Path, &item.UserAgent, &detail,
			&item.OccurredAt, &item.ReceivedAt)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(detail, &item.Detail)
	return item, nil
}
