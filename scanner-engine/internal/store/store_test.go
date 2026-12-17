package store_test

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"skryx/scanner/internal/report"
	"skryx/scanner/internal/store"
	"skryx/scanner/models"
)

// newTestDSN 创建隔离测试数据库并返回其连接串，测试结束后删除该数据库。
// 未设置 SKX_TEST_PG_DSN 时自动跳过，避免触碰真实业务库。
func newTestDSN(t *testing.T) string {
	t.Helper()
	adminDSN := os.Getenv("SKX_TEST_PG_DSN")
	if adminDSN == "" {
		adminDSN = os.Getenv("SKX_TEST_PG_ADMIN_DSN")
	}
	if adminDSN == "" {
		t.Skip("SKX_TEST_PG_DSN not set; skipping PostgreSQL integration tests")
	}

	ctx := context.Background()
	admin, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatalf("connect admin database: %v", err)
	}

	dbName := fmt.Sprintf("skryx_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+dbName); err != nil {
		_ = admin.Close(ctx)
		t.Fatalf("create test database: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, _ = admin.Exec(cleanupCtx, "DROP DATABASE "+dbName+" WITH (FORCE)")
		_ = admin.Close(cleanupCtx)
	})

	parsed, err := pgx.ParseConfig(adminDSN)
	if err != nil {
		t.Fatalf("parse admin dsn: %v", err)
	}
	target := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(parsed.User, parsed.Password),
		Host:     net.JoinHostPort(parsed.Host, strconv.Itoa(int(parsed.Port))),
		Path:     dbName,
		RawQuery: "sslmode=disable",
	}
	return target.String()
}

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	dsn := newTestDSN(t)
	if err := store.Migrate(context.Background(), dsn); err != nil {
		t.Fatalf("migrate test store: %v", err)
	}
	st, err := store.Open(context.Background(), dsn)
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	t.Cleanup(st.Close)
	return st
}

// TestSchemaMigrationFromLegacy 验证旧库升级：补 task_no、重置硬编码状态与置信度。
func TestSchemaMigrationFromLegacy(t *testing.T) {
	dsn := newTestDSN(t)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect test database: %v", err)
	}
	legacy := []string{
		`CREATE SCHEMA scanner`,
		`CREATE TABLE scanner.scan_tasks (
			id uuid PRIMARY KEY, name text NOT NULL DEFAULT '', target text NOT NULL,
			target_type text NOT NULL DEFAULT 'web', status text NOT NULL DEFAULT 'pending', job_id bigint,
			error text NOT NULL DEFAULT '', total_urls integer NOT NULL DEFAULT 0,
			scanned_urls integer NOT NULL DEFAULT 0, vuln_count integer NOT NULL DEFAULT 0,
			config jsonb NOT NULL DEFAULT '{}'::jsonb, target_info jsonb,
			created_at timestamptz NOT NULL DEFAULT now(), started_at timestamptz, completed_at timestamptz
		)`,
		`CREATE TABLE scanner.scan_results (
			id uuid PRIMARY KEY, task_id uuid NOT NULL REFERENCES scanner.scan_tasks(id) ON DELETE CASCADE,
			type text NOT NULL, category text NOT NULL DEFAULT '', severity text NOT NULL DEFAULT '',
			url text NOT NULL, method text NOT NULL DEFAULT 'GET', parameter text NOT NULL DEFAULT '',
			payload text NOT NULL DEFAULT '', evidence text NOT NULL DEFAULT '', description text NOT NULL DEFAULT '',
			solution text NOT NULL DEFAULT '', reference jsonb NOT NULL DEFAULT '[]'::jsonb,
			cvss double precision NOT NULL DEFAULT 0, cwe text NOT NULL DEFAULT '',
			confidence text NOT NULL DEFAULT 'high', status text NOT NULL DEFAULT 'confirmed',
			tags jsonb NOT NULL DEFAULT '[]'::jsonb, found_at timestamptz NOT NULL DEFAULT now()
		)`,
	}
	for _, statement := range legacy {
		if _, err := conn.Exec(ctx, statement); err != nil {
			_ = conn.Close(ctx)
			t.Fatalf("create legacy schema: %v", err)
		}
	}
	taskID := uuid.NewString()
	if _, err := conn.Exec(ctx,
		`INSERT INTO scanner.scan_tasks (id, name, target, status) VALUES ($1, 'legacy', 'http://target', 'completed')`,
		taskID); err != nil {
		_ = conn.Close(ctx)
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx,
		`INSERT INTO scanner.scan_results (id, task_id, type, severity, url, confidence, status)
		 VALUES ($1, $2, 'legacy-vuln', 'high', 'http://target/a', 'high', 'confirmed')`,
		uuid.NewString(), taskID); err != nil {
		_ = conn.Close(ctx)
		t.Fatal(err)
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}

	if err := store.Migrate(ctx, dsn); err != nil {
		t.Fatalf("migrate legacy store: %v", err)
	}
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open migrated store: %v", err)
	}
	defer st.Close()

	task, err := st.GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if task.TaskNo <= 0 {
		t.Fatalf("legacy task_no not backfilled: %#v", task)
	}
	results, err := st.ListResults(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Status != "new" || results[0].Confidence != "medium" {
		t.Fatalf("legacy result not normalized: %#v", results)
	}
}

func TestTaskLifecycle(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	task := &models.ScanTask{
		ID:           uuid.NewString(),
		Name:         "unit-task",
		Target:       "http://127.0.0.1:9000/app",
		TargetType:   "web",
		Status:       "pending",
		Scope:        []string{"/app"},
		ExcludePaths: []string{"/app/logout"},
		Concurrency:  500,
		MaxDepth:     3,
		Timeout:      10,
		TemplateSet:  "selected",
		TemplateKeys: []string{"official:CVE-2026-1001"},
		Tags:         []string{"cve"},
		Severities:   []string{"high"},
		Login: &models.ScanLogin{
			SuccessStatus: 200,
			Steps: []models.ScanLoginStep{{
				URL: "/login", Method: "POST", Body: "username=admin&password=secret",
				Headers: map[string]string{"Authorization": "Bearer secret", "X-Trace": "ok"},
				Extract: []models.ScanLoginExtract{{Name: "csrf", Regex: `token=([a-z]+)`}},
			}},
		},
		CreatedAt: time.Now(),
	}
	if err := st.CreateTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	running, err := st.MarkRunning(ctx, task.ID)
	if err != nil || !running {
		t.Fatalf("MarkRunning = %v, %v", running, err)
	}
	if err := st.UpdateProgress(ctx, task.ID, 5, 2, 1); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishTask(ctx, task.ID, "completed", "", 5, 5, 2); err != nil {
		t.Fatal(err)
	}

	got, err := st.GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "completed" || got.Statistics == nil || got.Statistics.TotalURLs != 5 || got.Statistics.VulnCount != 2 {
		t.Fatalf("task = %#v", got)
	}
	if got.TaskNo <= 0 {
		t.Fatalf("task_no must be generated: %#v", got)
	}
	if got.Concurrency != 500 || got.MaxDepth != 3 || got.Timeout != 10 || len(got.Scope) != 1 || len(got.ExcludePaths) != 1 {
		t.Fatalf("task scan snapshot = %#v", got)
	}
	if got.TemplateSet != "selected" || len(got.TemplateKeys) != 1 || len(got.Tags) != 1 || len(got.Severities) != 1 {
		t.Fatalf("task template snapshot = %#v", got)
	}
	if got.Login == nil || len(got.Login.Steps) != 1 || got.Login.SuccessStatus != 200 {
		t.Fatalf("task login snapshot = %#v", got.Login)
	}
	step := got.Login.Steps[0]
	if step.URL != "/login" || step.Body != "***" || step.Headers["Authorization"] != "***" ||
		step.Headers["X-Trace"] != "ok" || len(step.Extract) != 1 {
		t.Fatalf("login step not sanitized: %#v", step)
	}

	list, total, err := st.ListTasks(ctx, "", 10, 0)
	if err != nil || total != 1 || len(list) != 1 {
		t.Fatalf("ListTasks total=%d len=%d err=%v", total, len(list), err)
	}
	active, _, err := st.ListTasks(ctx, "active", 10, 0)
	if err != nil || len(active) != 0 {
		t.Fatalf("active tasks = %#v, %v", active, err)
	}
}

func TestResultsPersistence(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	task := &models.ScanTask{
		ID: uuid.NewString(), Name: "results", Target: "http://target", TargetType: "web", Status: "running", CreatedAt: time.Now(),
	}
	if err := st.CreateTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	vuln := &models.Vulnerability{
		ID: uuid.NewString(), TaskID: task.ID, Type: "SQL注入", Category: "injection",
		Severity: "critical", URL: "http://target/api/login", Method: "POST",
		Evidence: "SQL syntax error", Description: "desc", Solution: "fix",
		Reference: []string{"https://example.com"}, CVSS: 9.8, CWE: "CWE-89",
		Confidence: "high", Status: "verified", Tags: []string{"sqli"}, FoundAt: time.Now(),
	}
	if err := st.InsertResults(ctx, []*models.Vulnerability{vuln}); err != nil {
		t.Fatal(err)
	}

	results, err := st.ListResults(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %d", len(results))
	}
	if results[0].Type != "SQL注入" || results[0].Reference[0] != "https://example.com" || results[0].Tags[0] != "sqli" {
		t.Fatalf("result = %#v", results[0])
	}

	affected, err := st.UpdateResultStatus(ctx, vuln.ID, "false_positive")
	if err != nil || affected != 1 {
		t.Fatalf("UpdateResultStatus affected=%d err=%v", affected, err)
	}
	results, err = st.ListResults(ctx, task.ID)
	if err != nil || results[0].Status != "false_positive" || results[0].StatusUpdatedAt.IsZero() {
		t.Fatalf("updated result = %#v, err=%v", results[0], err)
	}

	open := &models.Vulnerability{
		ID: uuid.NewString(), TaskID: task.ID, Type: "开放重定向", Category: "redirect",
		Severity: "high", URL: "http://target/api/redirect", Method: "GET",
		Confidence: "medium", Status: "new", FoundAt: time.Now(),
	}
	if err := st.InsertResults(ctx, []*models.Vulnerability{open}); err != nil {
		t.Fatal(err)
	}

	summary, err := st.Summary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if summary.TotalTasks != 1 || summary.TotalFindings != 2 || summary.OpenFindings != 1 ||
		summary.CriticalCount != 0 || summary.HighCount != 1 {
		t.Fatalf("summary = %#v", summary)
	}
}

func TestAssetAuthorizationPersistence(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now()

	asset := &models.Asset{
		ID: uuid.NewString(), Kind: "domain", Value: "example.com", Normalized: "example.com",
		Environment: "lab", Tags: []string{"lab"}, CreatedAt: now,
	}
	if err := st.CreateAsset(ctx, asset); err != nil {
		t.Fatal(err)
	}
	loadedAsset, err := st.GetAsset(ctx, asset.ID)
	if err != nil || loadedAsset.Normalized != "example.com" {
		t.Fatalf("asset = %#v, err=%v", loadedAsset, err)
	}
	assets, total, err := st.ListAssets(ctx, 10, 0)
	if err != nil || total != 1 || len(assets) != 1 {
		t.Fatalf("assets total=%d len=%d err=%v", total, len(assets), err)
	}

	authz := &models.Authorization{
		ID: uuid.NewString(), AssetID: asset.ID,
		Scope: map[string]interface{}{"paths": []string{"/app"}}, AllowedCIDRs: []string{"93.184.216.0/24"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		ApprovedBy: "admin", DocumentRef: "lab-001", Status: "active", CreatedAt: now,
	}
	if err := st.CreateAuthorization(ctx, authz); err != nil {
		t.Fatal(err)
	}
	loadedAuth, err := st.GetAuthorization(ctx, authz.ID)
	if err != nil || loadedAuth.AssetValue != "example.com" || loadedAuth.Status != "active" {
		t.Fatalf("authorization = %#v, err=%v", loadedAuth, err)
	}
	authorizations, total, err := st.ListAuthorizations(ctx, "active", 10, 0)
	if err != nil || total != 1 || len(authorizations) != 1 {
		t.Fatalf("authorizations total=%d len=%d err=%v", total, len(authorizations), err)
	}

	task := &models.ScanTask{
		ID: uuid.NewString(), Name: "authorized", Target: "https://example.com", TargetType: "web",
		Status: "pending", AuthzID: authz.ID, CreatedAt: now,
	}
	if err := st.CreateTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	loadedTask, err := st.GetTask(ctx, task.ID)
	if err != nil || loadedTask.AuthzID != authz.ID {
		t.Fatalf("task authz = %#v, err=%v", loadedTask, err)
	}
	vuln := &models.Vulnerability{
		ID: uuid.NewString(), TaskID: task.ID, AuthzID: authz.ID, Source: "scan",
		Type: "SQL 注入", Severity: "critical", URL: "https://example.com/app", CWE: "CWE-89",
		Status: "new", FoundAt: now,
	}
	if err := st.InsertResults(ctx, []*models.Vulnerability{vuln}); err != nil {
		t.Fatal(err)
	}
	results, err := st.ListResults(ctx, task.ID)
	if err != nil || len(results) != 1 || results[0].AuthzID != authz.ID ||
		results[0].Source != "scan" || results[0].CWEID != "CWE-89" {
		t.Fatalf("finding = %#v, err=%v", results, err)
	}

	affected, err := st.RevokeAuthorization(ctx, authz.ID)
	if err != nil || affected != 1 {
		t.Fatalf("revoke affected=%d err=%v", affected, err)
	}
	loadedAuth, err = st.GetAuthorization(ctx, authz.ID)
	if err != nil || loadedAuth.Status != "revoked" {
		t.Fatalf("revoked authorization = %#v, err=%v", loadedAuth, err)
	}
}

func TestReportPersistence(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	task := &models.ScanTask{
		ID: uuid.NewString(), Name: "report-task", Target: "http://target", TargetType: "web",
		Status: "completed", CreatedAt: time.Now().Add(-time.Minute), StartedAt: time.Now().Add(-time.Minute), CompletedAt: time.Now(),
		Statistics: &models.TaskStatistics{TotalURLs: 2, ScannedURLs: 2, VulnCount: 1},
	}
	if err := st.CreateTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	vuln := &models.Vulnerability{
		ID: uuid.NewString(), TaskID: task.ID, Type: "SQL 注入", Category: "injection",
		Severity: "critical", URL: "http://target/login", FoundAt: time.Now(),
	}
	if err := st.InsertResults(ctx, []*models.Vulnerability{vuln}); err != nil {
		t.Fatal(err)
	}

	snapshot := report.Build(uuid.NewString(), "report-task 扫描报告", task, []*models.Vulnerability{vuln}, time.Now())
	if err := st.CreateReport(ctx, snapshot); err != nil {
		t.Fatal(err)
	}

	list, total, err := st.ListReports(ctx, "", 10, 0)
	if err != nil || total != 1 || len(list) != 1 {
		t.Fatalf("ListReports total=%d len=%d err=%v", total, len(list), err)
	}
	if list[0].Summary.TotalCount != 1 || list[0].Title != snapshot.Title {
		t.Fatalf("meta = %#v", list[0])
	}
	filtered, total, err := st.ListReports(ctx, task.ID, 10, 0)
	if err != nil || total != 1 || len(filtered) != 1 {
		t.Fatalf("filtered reports total=%d err=%v", total, err)
	}

	loaded, err := st.GetReport(ctx, snapshot.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.TaskID != task.ID || len(loaded.Vulnerabilities) != 1 || loaded.Summary.CriticalCount != 1 {
		t.Fatalf("loaded report = %#v", loaded)
	}

	// 保留策略：只保留最新一份。
	for index := 0; index < 2; index++ {
		extra := report.Build(uuid.NewString(), "extra report", task, []*models.Vulnerability{vuln}, time.Now().Add(time.Duration(index+1)*time.Second))
		if err := st.CreateReport(ctx, extra); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.PruneReports(ctx, 1); err != nil {
		t.Fatal(err)
	}
	remaining, total, err := st.ListReports(ctx, "", 10, 0)
	if err != nil || total != 1 || len(remaining) != 1 {
		t.Fatalf("after prune total=%d err=%v", total, err)
	}

	deleted, err := st.DeleteReport(ctx, remaining[0].ID)
	if err != nil || deleted != 1 {
		t.Fatalf("delete report deleted=%d err=%v", deleted, err)
	}
	if _, total, err = st.ListReports(ctx, "", 10, 0); err != nil || total != 0 {
		t.Fatalf("after delete total=%d err=%v", total, err)
	}
}

func TestProxyFlowPersistence(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	now := time.Now()
	flows := []*models.ProxyFlow{
		{ID: uuid.NewString(), Method: "GET", URL: "http://a.test/one", Host: "a.test", Path: "/one", StatusCode: 200, ReqHeaders: map[string]string{"Accept": "*/*"}, RespHeaders: map[string]string{"Content-Type": "text/plain"}, RespBody: "ok", ContentType: "text/plain", ResponseSize: 2, DurationMs: 3, CreatedAt: now.Add(-2 * time.Minute)},
		{ID: uuid.NewString(), Method: "POST", URL: "http://a.test/two", Host: "a.test", Path: "/two", StatusCode: 201, ReqBody: "x=1", ContentType: "application/json", CreatedAt: now.Add(-time.Minute)},
		{ID: uuid.NewString(), Method: "GET", URL: "http://b.test/three", Host: "b.test", Path: "/three", StatusCode: 404, CreatedAt: now},
	}
	if err := st.InsertProxyFlows(ctx, flows); err != nil {
		t.Fatal(err)
	}

	list, total, err := st.ListProxyFlows(ctx, store.ProxyFlowFilter{Limit: 10})
	if err != nil || total != 3 || len(list) != 3 {
		t.Fatalf("list total=%d len=%d err=%v", total, len(list), err)
	}
	if list[0].Host != "b.test" {
		t.Fatalf("flows must be newest first: %#v", list[0])
	}

	byHost, total, err := st.ListProxyFlows(ctx, store.ProxyFlowFilter{Host: "a.test", Limit: 10})
	if err != nil || total != 2 {
		t.Fatalf("host filter total=%d err=%v", total, err)
	}
	if len(byHost) != 2 {
		t.Fatalf("host flows = %d", len(byHost))
	}

	byMethod, total, err := st.ListProxyFlows(ctx, store.ProxyFlowFilter{Method: "post", Limit: 10})
	if err != nil || total != 1 || byMethod[0].Method != "POST" {
		t.Fatalf("method filter total=%d err=%v", total, err)
	}

	_, total, err = st.ListProxyFlows(ctx, store.ProxyFlowFilter{Search: "three", Limit: 10})
	if err != nil || total != 1 {
		t.Fatalf("search filter total=%d err=%v", total, err)
	}

	detail, err := st.GetProxyFlow(ctx, flows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.ReqHeaders["Accept"] != "*/*" || detail.RespBody != "ok" || !detail.HasResponseBody {
		t.Fatalf("detail = %#v", detail)
	}

	hosts, err := st.ListProxyFlowHosts(ctx, 10)
	if err != nil || len(hosts) != 2 {
		t.Fatalf("hosts = %#v, %v", hosts, err)
	}

	deleted, err := st.PruneProxyFlows(ctx, 2)
	if err != nil || deleted != 1 {
		t.Fatalf("prune deleted=%d err=%v", deleted, err)
	}

	cleared, err := st.ClearProxyFlows(ctx)
	if err != nil || cleared != 2 {
		t.Fatalf("clear deleted=%d err=%v", cleared, err)
	}
	_, total, err = st.ListProxyFlows(ctx, store.ProxyFlowFilter{Limit: 10})
	if err != nil || total != 0 {
		t.Fatalf("after clear total=%d err=%v", total, err)
	}
}
