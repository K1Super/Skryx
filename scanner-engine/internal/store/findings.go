package store

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5/pgtype"

	"skryx/scanner/models"
)

// scanResultColumns 与 scanResultRow 让列表与详情共用同一份字段映射。
const scanResultColumns = `id, task_id, COALESCE(authz_id::text, ''), COALESCE(asset_id::text, ''), source,
	type, category, severity, url, method, parameter, payload, evidence,
	description, solution, reference, cvss, cwe, COALESCE(cwe_id, ''), confidence, status,
	verification_state, exploit_state, COALESCE(dedupe_key, ''), first_seen, last_seen,
	status_updated_at, tags, found_at`

const scanResultFrom = ` FROM scanner.scan_results`

func scanResultRow(row rowScanner) (*models.Vulnerability, error) {
	v := &models.Vulnerability{}
	var refs, tags []byte
	var statusUpdatedAt pgtype.Timestamptz
	if err := row.Scan(
		&v.ID, &v.TaskID, &v.AuthzID, &v.AssetID, &v.Source, &v.Type, &v.Category, &v.Severity, &v.URL, &v.Method,
		&v.Parameter, &v.Payload, &v.Evidence, &v.Description, &v.Solution,
		&refs, &v.CVSS, &v.CWE, &v.CWEID, &v.Confidence, &v.Status,
		&v.VerificationState, &v.ExploitState, &v.DedupeKey, &v.FirstSeen, &v.LastSeen,
		&statusUpdatedAt, &tags, &v.FoundAt,
	); err != nil {
		return nil, err
	}
	if statusUpdatedAt.Valid {
		v.StatusUpdatedAt = statusUpdatedAt.Time
	}
	_ = json.Unmarshal(refs, &v.Reference)
	_ = json.Unmarshal(tags, &v.Tags)
	return v, nil
}

// GetVulnerability 读取单条发现的完整详情。
func (s *Store) GetVulnerability(ctx context.Context, id string) (*models.Vulnerability, error) {
	return scanResultRow(s.pool.QueryRow(ctx, `SELECT `+scanResultColumns+scanResultFrom+` WHERE id = $1`, id))
}

// FindingsStats 返回发现聚合；taskID 为空时与列表默认口径一致，统计当前任务。
func (s *Store) FindingsStats(ctx context.Context, taskID string) (*models.FindingsStats, error) {
	stats := &models.FindingsStats{
		TaskID:     taskID,
		BySeverity: map[string]int{},
		ByStatus:   map[string]int{},
		BySource:   map[string]int{},
		TopTypes:   []models.FindingCount{},
		TopURLs:    []models.FindingCount{},
	}
	where := ""
	args := []any{}
	if taskID != "" {
		where = " WHERE task_id = $1"
		args = append(args, taskID)
	} else {
		where = ` WHERE task_id = COALESCE(
			(SELECT id FROM scanner.scan_tasks WHERE status IN ('pending', 'running') ORDER BY created_at DESC LIMIT 1),
			(SELECT id FROM scanner.scan_tasks WHERE vuln_count > 0 ORDER BY created_at DESC LIMIT 1),
			(SELECT id FROM scanner.scan_tasks ORDER BY created_at DESC LIMIT 1)
		)`
	}

	if err := s.pool.QueryRow(ctx,
		`SELECT count(*),
		        count(*) FILTER (WHERE status NOT IN ('false_positive', 'fixed')),
		        count(DISTINCT COALESCE(NULLIF(type, ''), '未分类'))
		 FROM scanner.scan_results`+where, args...).
		Scan(&stats.Total, &stats.Open, &stats.TypeCount); err != nil {
		return nil, err
	}

	if err := s.queryCountMap(ctx,
		`SELECT COALESCE(NULLIF(severity, ''), 'info'), count(*) FROM scanner.scan_results`+
			where+` GROUP BY 1`, args, stats.BySeverity); err != nil {
		return nil, err
	}
	if err := s.queryCountMap(ctx,
		`SELECT COALESCE(NULLIF(status, ''), 'new'), count(*) FROM scanner.scan_results`+
			where+` GROUP BY 1`, args, stats.ByStatus); err != nil {
		return nil, err
	}
	if err := s.queryCountMap(ctx,
		`SELECT COALESCE(NULLIF(source, ''), 'scan'), count(*) FROM scanner.scan_results`+
			where+` GROUP BY 1`, args, stats.BySource); err != nil {
		return nil, err
	}

	topTypes, err := s.queryTopCounts(ctx,
		`SELECT COALESCE(NULLIF(type, ''), '未分类') AS label, count(*) AS total
		 FROM scanner.scan_results`+where+` GROUP BY label ORDER BY total DESC, label ASC LIMIT 10`, args)
	if err != nil {
		return nil, err
	}
	stats.TopTypes = topTypes

	topURLs, err := s.queryTopCounts(ctx,
		`SELECT COALESCE(NULLIF(url, ''), '未知') AS label, count(*) AS total
		 FROM scanner.scan_results`+where+` GROUP BY label ORDER BY total DESC, label ASC LIMIT 10`, args)
	if err != nil {
		return nil, err
	}
	stats.TopURLs = topURLs
	return stats, nil
}

func (s *Store) queryCountMap(ctx context.Context, query string, args []any, target map[string]int) error {
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var key string
		var count int
		if err := rows.Scan(&key, &count); err != nil {
			return err
		}
		target[key] = count
	}
	return rows.Err()
}

func (s *Store) queryTopCounts(ctx context.Context, query string, args []any) ([]models.FindingCount, error) {
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]models.FindingCount, 0, 10)
	for rows.Next() {
		item := models.FindingCount{}
		if err := rows.Scan(&item.Key, &item.Count); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
