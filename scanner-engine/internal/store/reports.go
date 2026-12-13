package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"skryx/scanner/models"
)

// CreateReport 持久化报告快照。
func (s *Store) CreateReport(ctx context.Context, report *models.ScanReport) error {
	summary, err := json.Marshal(report.Summary)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(report)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO scanner.scan_reports
		 (id, task_id, title, task_name, target, summary, payload, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		report.ID, report.TaskID, report.Title, report.TaskName, report.Target,
		summary, payload, report.GeneratedAt,
	)
	return err
}

// ListReports 分页查询报告历史，可按任务过滤。
func (s *Store) ListReports(ctx context.Context, taskID string, limit, offset int) ([]*models.ReportMeta, int, error) {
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
	args := make([]any, 0, 1)
	if taskID = strings.TrimSpace(taskID); taskID != "" {
		args = append(args, taskID)
		where = " WHERE task_id::text = $1"
	}

	var total int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM scanner.scan_reports`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	query := fmt.Sprintf(`SELECT id, task_id, title, task_name, target, summary, created_at
		FROM scanner.scan_reports%s ORDER BY created_at DESC, id DESC LIMIT $%d OFFSET $%d`,
		where, len(args)+1, len(args)+2)
	listArgs := append(append([]any{}, args...), limit, offset)

	rows, err := s.pool.Query(ctx, query, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	reports := make([]*models.ReportMeta, 0, limit)
	for rows.Next() {
		meta := &models.ReportMeta{}
		var summary []byte
		if err := rows.Scan(
			&meta.ID, &meta.TaskID, &meta.Title, &meta.TaskName, &meta.Target,
			&summary, &meta.CreatedAt,
		); err != nil {
			return nil, 0, err
		}
		_ = json.Unmarshal(summary, &meta.Summary)
		reports = append(reports, meta)
	}
	return reports, total, rows.Err()
}

// GetReport 读取报告完整快照。
func (s *Store) GetReport(ctx context.Context, id string) (*models.ScanReport, error) {
	var payload []byte
	if err := s.pool.QueryRow(ctx,
		`SELECT payload FROM scanner.scan_reports WHERE id::text = $1`, id).Scan(&payload); err != nil {
		return nil, err
	}
	report := &models.ScanReport{}
	if err := json.Unmarshal(payload, report); err != nil {
		return nil, fmt.Errorf("解析报告快照失败: %w", err)
	}
	return report, nil
}

// DeleteReport 删除指定报告，返回受影响行数。
func (s *Store) DeleteReport(ctx context.Context, id string) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM scanner.scan_reports WHERE id::text = $1`, id)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// PruneReports 仅保留最新 keep 份报告，避免历史无限增长。
func (s *Store) PruneReports(ctx context.Context, keep int) (int64, error) {
	if keep < 1 {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM scanner.scan_reports WHERE id IN (
			SELECT id FROM scanner.scan_reports ORDER BY created_at DESC, id DESC OFFSET $1
		)`, keep)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
