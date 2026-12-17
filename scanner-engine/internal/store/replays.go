package store

import (
	"context"
	"encoding/json"
	"fmt"

	"skryx/scanner/models"
)

// CreateReplayRun 写入一次重放记录。
func (s *Store) CreateReplayRun(ctx context.Context, run *models.ReplayRun) error {
	requestHeaders, err := json.Marshal(run.RequestHeaders)
	if err != nil {
		return err
	}
	responseHeaders, err := json.Marshal(run.ResponseHeaders)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO scanner.replay_runs
			(id, authz_id, method, url, request_headers, status_code, response_headers,
			 duration_ms, evidence_ref, error, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, '')::uuid, $10, $11)`,
		run.ID, run.AuthzID, run.Method, run.URL, requestHeaders, run.StatusCode, responseHeaders,
		run.DurationMs, run.EvidenceRef, run.Error, run.CreatedAt)
	return err
}

const replaySelect = `SELECT id, authz_id::text, method, url, request_headers, status_code,
	response_headers, duration_ms, COALESCE(evidence_ref::text, ''), error, created_at
	FROM scanner.replay_runs`

// GetReplayRun 读取单条重放记录。
func (s *Store) GetReplayRun(ctx context.Context, id string) (*models.ReplayRun, error) {
	return scanReplayRow(s.pool.QueryRow(ctx, replaySelect+` WHERE id = $1`, id))
}

// ListReplayRuns 按创建时间倒序分页查询重放记录，可按授权过滤。
func (s *Store) ListReplayRuns(ctx context.Context, authzID string, limit, offset int) ([]*models.ReplayRun, int, error) {
	if limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}

	where := ""
	args := make([]any, 0, 3)
	if authzID != "" {
		args = append(args, authzID)
		where = " WHERE authz_id = $1"
	}

	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM scanner.replay_runs`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	query := fmt.Sprintf(`%s%s ORDER BY created_at DESC, id DESC LIMIT $%d OFFSET $%d`,
		replaySelect, where, len(args)+1, len(args)+2)
	rows, err := s.pool.Query(ctx, query, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items := make([]*models.ReplayRun, 0, limit)
	for rows.Next() {
		item, err := scanReplayRow(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

func scanReplayRow(row rowScanner) (*models.ReplayRun, error) {
	item := &models.ReplayRun{}
	var requestHeaders, responseHeaders []byte
	err := row.Scan(&item.ID, &item.AuthzID, &item.Method, &item.URL, &requestHeaders,
		&item.StatusCode, &responseHeaders, &item.DurationMs, &item.EvidenceRef, &item.Error, &item.CreatedAt)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(requestHeaders, &item.RequestHeaders)
	_ = json.Unmarshal(responseHeaders, &item.ResponseHeaders)
	if item.RequestHeaders == nil {
		item.RequestHeaders = map[string]string{}
	}
	if item.ResponseHeaders == nil {
		item.ResponseHeaders = map[string]string{}
	}
	return item, nil
}
