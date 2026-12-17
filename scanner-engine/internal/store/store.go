package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"skryx/scanner/models"
)

// Store 基于 pgx 的任务与结果持久化层。
type Store struct {
	pool *pgxpool.Pool
}

// Open 连接数据库并只读校验迁移版本。
// 运行期不执行迁移，迁移只允许通过 skryx migrate 显式触发。
func Open(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres 连接失败: %w", err)
	}

	if err := VerifyVersion(ctx, dsn); err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// Ping 检查数据库连接，用于就绪探针。
func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// RiverReady 确认 River 队列表已迁移完成。
func (s *Store) RiverReady(ctx context.Context) error {
	var ready bool
	if err := s.pool.QueryRow(ctx, `SELECT to_regclass('river_job') IS NOT NULL`).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return errors.New("river_job 表不存在")
	}
	return nil
}

func (s *Store) Close() {
	if s.pool != nil {
		s.pool.Close()
	}
}

func (s *Store) CreateTask(ctx context.Context, task *models.ScanTask) error {
	return createTask(ctx, s.pool, task)
}

// CreateTaskTx 在调用方事务内创建任务，用于与 River 入队保持原子性。
func (s *Store) CreateTaskTx(ctx context.Context, tx pgx.Tx, task *models.ScanTask) error {
	return createTask(ctx, tx, task)
}

// Begin 开启事务，供扫描服务把任务行与队列消息写入同一事务。
func (s *Store) Begin(ctx context.Context) (pgx.Tx, error) {
	return s.pool.Begin(ctx)
}

type dbExecutor interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

func createTask(ctx context.Context, exec dbExecutor, task *models.ScanTask) error {
	config, err := json.Marshal(map[string]interface{}{
		"template_set":  task.TemplateSet,
		"template_keys": task.TemplateKeys,
		"tags":          task.Tags,
		"severities":    task.Severities,
		"scope":         task.Scope,
		"exclude_paths": task.ExcludePaths,
		"concurrency":   task.Concurrency,
		"max_depth":     task.MaxDepth,
		"timeout":       task.Timeout,
		"login":         sanitizeLoginForConfig(task.Login),
	})
	if err != nil {
		return err
	}
	var jobID any
	if task.JobID > 0 {
		jobID = task.JobID
	}
	_, err = exec.Exec(ctx,
		`INSERT INTO scanner.scan_tasks (id, name, target, target_type, status, job_id, authz_id, config)
		 VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, '')::uuid, $8)`,
		task.ID, task.Name, task.Target, task.TargetType, task.Status, jobID, task.AuthzID, config)
	return err
}

// MarkRunning 将待处理或待重试的任务置为 running，返回是否发生了状态变更。
// 允许 failed → running：River 自动重试与进程重启恢复都会复用同一任务记录。
func (s *Store) MarkRunning(ctx context.Context, taskID string) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE scanner.scan_tasks SET status = 'running', started_at = now()
		 WHERE id = $1 AND status IN ('pending', 'failed')`, taskID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// MarkStopped 将待处理或运行中的任务置为 stopped，返回是否发生了状态变更。
// 已结束的任务不会被覆盖，调用方据此判断终止请求是否仍然有效。
func (s *Store) MarkStopped(ctx context.Context, taskID string) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE scanner.scan_tasks SET status = 'stopped', completed_at = now()
		 WHERE id = $1 AND status IN ('pending', 'running')`, taskID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// CountActiveTasks 统计待处理与运行中的任务数，用于队列容量控制。
func (s *Store) CountActiveTasks(ctx context.Context) (int, error) {
	var count int
	err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM scanner.scan_tasks WHERE status IN ('pending', 'running')`).Scan(&count)
	return count, err
}

// ReconcileRunningTasks 收尾上次进程异常退出时遗留的 running 任务。
// 单实例部署下，进程启动时不存在合法的 running 任务。
func (s *Store) ReconcileRunningTasks(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE scanner.scan_tasks
		 SET status = 'failed', error = 'engine restarted before task finished', completed_at = now()
		 WHERE status = 'running'`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (s *Store) UpdateProgress(ctx context.Context, taskID string, totalURLs, scannedURLs, vulnCount int) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE scanner.scan_tasks SET total_urls = $2, scanned_urls = $3, vuln_count = $4 WHERE id = $1`,
		taskID, totalURLs, scannedURLs, vulnCount)
	return err
}

func (s *Store) SaveTargetInfo(ctx context.Context, taskID string, info *models.TargetInfo) error {
	data, err := json.Marshal(info)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `UPDATE scanner.scan_tasks SET target_info = $2 WHERE id = $1`, taskID, data)
	return err
}

// FinishTask 写入任务终态与统计。已处于 stopped 的任务保留 stopped 状态，
// 已结束（completed/failed）的任务不会被二次收尾覆盖。
func (s *Store) FinishTask(ctx context.Context, taskID, status, errMsg string, totalURLs, scannedURLs, vulnCount int) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE scanner.scan_tasks
		 SET status = CASE WHEN status = 'stopped' THEN status ELSE $2 END,
		     error = $3, total_urls = $4, scanned_urls = $5, vuln_count = $6, completed_at = now()
		 WHERE id = $1 AND status IN ('pending', 'running', 'stopped')`,
		taskID, status, errMsg, totalURLs, scannedURLs, vulnCount)
	return err
}

func (s *Store) InsertResults(ctx context.Context, vulns []*models.Vulnerability) error {
	if len(vulns) == 0 {
		return nil
	}

	batch := &pgx.Batch{}
	for _, v := range vulns {
		refs, _ := json.Marshal(v.Reference)
		tags, _ := json.Marshal(v.Tags)
		source := v.Source
		if source == "" {
			source = "scan"
		}
		status := v.Status
		if status == "" {
			status = "new"
		}
		verification := v.VerificationState
		if verification == "" {
			verification = "none"
		}
		exploit := v.ExploitState
		if exploit == "" {
			exploit = "none"
		}
		cweID := v.CWEID
		if cweID == "" {
			cweID = v.CWE
		}
		foundAt := v.FoundAt
		if foundAt.IsZero() {
			foundAt = time.Now()
		}
		firstSeen := v.FirstSeen
		if firstSeen.IsZero() {
			firstSeen = foundAt
		}
		lastSeen := v.LastSeen
		if lastSeen.IsZero() {
			lastSeen = foundAt
		}
		batch.Queue(
			`INSERT INTO scanner.scan_results
			 (id, task_id, authz_id, asset_id, source, type, category, severity, url, method, parameter, payload, evidence,
			  description, solution, reference, cvss, cwe, cwe_id, confidence, status, verification_state, exploit_state,
			  dedupe_key, first_seen, last_seen, tags, found_at)
			 VALUES ($1,$2,NULLIF($3,'')::uuid,NULLIF($4,'')::uuid,COALESCE(NULLIF($5,''),'scan'),$6,$7,$8,$9,$10,$11,$12,$13,
			         $14,$15,$16,$17,$18,NULLIF($19,''),$20,$21,$22,$23,NULLIF($24,''),$25,$26,$27,$28)`,
			v.ID, v.TaskID, v.AuthzID, v.AssetID, source, v.Type, v.Category, v.Severity, v.URL, v.Method, v.Parameter,
			v.Payload, v.Evidence, v.Description, v.Solution, refs, v.CVSS, v.CWE, cweID, v.Confidence, status,
			verification, exploit, v.DedupeKey, firstSeen, lastSeen, tags, foundAt,
		)
	}

	br := s.pool.SendBatch(ctx, batch)
	defer br.Close()
	for range vulns {
		if _, err := br.Exec(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ListResults(ctx context.Context, taskID string) ([]*models.Vulnerability, error) {
	query := `SELECT ` + scanResultColumns + scanResultFrom
	args := []any{}
	if taskID != "" {
		query += ` WHERE task_id = $1`
		args = append(args, taskID)
	} else {
		query += ` WHERE task_id = COALESCE(
			(SELECT id FROM scanner.scan_tasks WHERE status IN ('pending', 'running') ORDER BY created_at DESC LIMIT 1),
			(SELECT id FROM scanner.scan_tasks WHERE vuln_count > 0 ORDER BY created_at DESC LIMIT 1),
			(SELECT id FROM scanner.scan_tasks ORDER BY created_at DESC LIMIT 1)
		)`
	}
	query += ` ORDER BY found_at DESC`

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	results := make([]*models.Vulnerability, 0)
	for rows.Next() {
		v, err := scanResultRow(rows)
		if err != nil {
			return nil, err
		}
		results = append(results, v)
	}
	return results, rows.Err()
}

// UpdateResultStatus 更新单条漏洞的处置状态，返回受影响行数。
func (s *Store) UpdateResultStatus(ctx context.Context, resultID, status string) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE scanner.scan_results SET status = $2, status_updated_at = now() WHERE id = $1`,
		resultID, status)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// Summary 汇总任务数与漏洞分布；严重度只统计未关闭结果，历史总数单独统计。
func (s *Store) Summary(ctx context.Context) (*models.ScanSummary, error) {
	summary := &models.ScanSummary{}
	if err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*), COUNT(*) FILTER (WHERE status IN ('pending', 'running'))
		 FROM scanner.scan_tasks`).Scan(&summary.TotalTasks, &summary.ActiveTasks); err != nil {
		return nil, err
	}
	if err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM scanner.scan_results`).Scan(&summary.TotalFindings); err != nil {
		return nil, err
	}

	rows, err := s.pool.Query(ctx,
		`SELECT severity, COUNT(*) FROM scanner.scan_results
		 WHERE status NOT IN ('false_positive', 'fixed')
		 GROUP BY severity`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var severity string
		var count int
		if err := rows.Scan(&severity, &count); err != nil {
			return nil, err
		}
		summary.OpenFindings += count
		switch severity {
		case "critical":
			summary.CriticalCount += count
		case "high":
			summary.HighCount += count
		case "medium":
			summary.MediumCount += count
		case "low":
			summary.LowCount += count
		default:
			summary.InfoCount += count
		}
	}
	return summary, rows.Err()
}

func (s *Store) LatestTask(ctx context.Context) (*models.ScanTask, error) {
	return s.queryTask(ctx,
		`SELECT `+taskSelectColumns+`
		 FROM scanner.scan_tasks t ORDER BY t.created_at DESC LIMIT 1`)
}

func (s *Store) GetTask(ctx context.Context, taskID string) (*models.ScanTask, error) {
	return s.queryTask(ctx,
		`SELECT `+taskSelectColumns+`
		 FROM scanner.scan_tasks t WHERE t.id = $1`, taskID)
}

func (s *Store) LatestActiveTask(ctx context.Context) (*models.ScanTask, error) {
	return s.queryTask(ctx,
		`SELECT `+taskSelectColumns+`
		 FROM scanner.scan_tasks t
		 WHERE t.status IN ('pending', 'running') ORDER BY t.created_at DESC LIMIT 1`)
}

// ListTasks 分页查询任务，status 支持具体状态或 active（pending+running）。
func (s *Store) ListTasks(ctx context.Context, status string, limit, offset int) ([]*models.ScanTask, int, error) {
	where := ""
	listArgs := make([]any, 0, 3)
	countArgs := make([]any, 0, 1)

	switch status {
	case "", "all":
	case "active":
		where = " WHERE t.status IN ('pending', 'running')"
	default:
		where = " WHERE t.status = $1"
		countArgs = append(countArgs, status)
		listArgs = append(listArgs, status)
	}

	var total int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM scanner.scan_tasks t`+where, countArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}

	query := `SELECT ` + taskSelectColumns + ` FROM scanner.scan_tasks t` + where + ` ORDER BY t.created_at DESC`
	if len(listArgs) > 0 {
		query += ` LIMIT $2 OFFSET $3`
	} else {
		query += ` LIMIT $1 OFFSET $2`
	}
	listArgs = append(listArgs, limit, offset)

	rows, err := s.pool.Query(ctx, query, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	tasks := make([]*models.ScanTask, 0)
	for rows.Next() {
		task, err := scanTaskRow(rows)
		if err != nil {
			return nil, 0, err
		}
		tasks = append(tasks, task)
	}
	return tasks, total, rows.Err()
}

const taskSelectColumns = `t.id, t.task_no, t.name, t.target, t.target_type, COALESCE(t.authz_id::text, ''), t.status, t.job_id,
	t.created_at, t.started_at, t.completed_at, t.total_urls, t.scanned_urls, t.vuln_count, t.target_info,
	COALESCE((SELECT r.severity FROM scanner.scan_results r
		WHERE r.task_id = t.id
		ORDER BY CASE r.severity
			WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END
		LIMIT 1), ''), t.config`

type rowScanner interface {
	Scan(dest ...any) error
}

func (s *Store) queryTask(ctx context.Context, query string, args ...any) (*models.ScanTask, error) {
	return scanTaskRow(s.pool.QueryRow(ctx, query, args...))
}

func scanTaskRow(row rowScanner) (*models.ScanTask, error) {
	task := &models.ScanTask{}
	var jobID pgtype.Int8
	var startedAt, completedAt pgtype.Timestamptz
	var targetInfo []byte
	var config []byte
	var totalURLs, scannedURLs, vulnCount int

	err := row.Scan(
		&task.ID, &task.TaskNo, &task.Name, &task.Target, &task.TargetType, &task.AuthzID, &task.Status, &jobID,
		&task.CreatedAt, &startedAt, &completedAt, &totalURLs, &scannedURLs, &vulnCount, &targetInfo,
		&task.MaxSeverity, &config,
	)
	if err != nil {
		return nil, err
	}

	if len(config) > 0 {
		var snapshot struct {
			TemplateSet  string            `json:"template_set"`
			TemplateKeys []string          `json:"template_keys"`
			Tags         []string          `json:"tags"`
			Severities   []string          `json:"severities"`
			Scope        []string          `json:"scope"`
			ExcludePaths []string          `json:"exclude_paths"`
			Concurrency  int               `json:"concurrency"`
			MaxDepth     int               `json:"max_depth"`
			Timeout      int               `json:"timeout"`
			Login        *models.ScanLogin `json:"login"`
		}
		if err := json.Unmarshal(config, &snapshot); err == nil {
			task.TemplateSet = snapshot.TemplateSet
			task.TemplateKeys = snapshot.TemplateKeys
			task.Tags = snapshot.Tags
			task.Severities = snapshot.Severities
			task.Scope = snapshot.Scope
			task.ExcludePaths = snapshot.ExcludePaths
			task.Concurrency = snapshot.Concurrency
			task.MaxDepth = snapshot.MaxDepth
			task.Timeout = snapshot.Timeout
			task.Login = snapshot.Login
		}
	}

	if jobID.Valid {
		task.JobID = jobID.Int64
	}
	if startedAt.Valid {
		task.StartedAt = startedAt.Time
	}
	if completedAt.Valid {
		task.CompletedAt = completedAt.Time
	}
	if len(targetInfo) > 0 {
		_ = json.Unmarshal(targetInfo, &task.TargetInfo)
	}
	task.Statistics = &models.TaskStatistics{
		TotalURLs:   totalURLs,
		ScannedURLs: scannedURLs,
		VulnCount:   vulnCount,
	}
	return task, nil
}
