package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"skryx/scanner/models"
)

// TestFindingsStatsAndDetail 验证发现聚合口径与单条详情字段。
func TestFindingsStatsAndDetail(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now()

	taskA := &models.ScanTask{
		ID: uuid.NewString(), Name: "findings-a", Target: "http://a.test", TargetType: "web",
		Status: "completed", CreatedAt: now.Add(-time.Minute),
	}
	taskB := &models.ScanTask{
		ID: uuid.NewString(), Name: "findings-b", Target: "http://b.test", TargetType: "web",
		Status: "completed", CreatedAt: now,
	}
	for _, task := range []*models.ScanTask{taskA, taskB} {
		if err := st.CreateTask(ctx, task); err != nil {
			t.Fatalf("create task: %v", err)
		}
	}

	detailID := uuid.NewString()
	findings := []*models.Vulnerability{
		{
			ID: detailID, TaskID: taskA.ID, Source: "scan", Type: "SQL 注入", Severity: "critical",
			URL: "http://a.test/app/login", Method: "GET", Status: "new", Description: "注入详情",
			Solution: "参数化查询", Reference: []string{"https://example.test/sqli"}, Tags: []string{"owasp-top10"},
			FoundAt: now.Add(-2 * time.Minute),
		},
		{
			ID: uuid.NewString(), TaskID: taskA.ID, Source: "verify", Type: "SQL 注入", Severity: "high",
			URL: "http://a.test/app/login", Method: "GET", Status: "false_positive", FoundAt: now.Add(-time.Minute),
		},
		{
			ID: uuid.NewString(), TaskID: taskA.ID, Source: "scan", Type: "XSS", Severity: "medium",
			URL: "http://a.test/app/comment", Method: "POST", Status: "fixed", FoundAt: now.Add(-time.Minute),
		},
		{
			ID: uuid.NewString(), TaskID: taskB.ID, Source: "import", Type: "SSRF", Severity: "low",
			URL: "http://b.test/api", Method: "GET", Status: "new", FoundAt: now,
		},
	}
	if err := st.InsertResults(ctx, findings); err != nil {
		t.Fatalf("insert results: %v", err)
	}

	stats, err := st.FindingsStats(ctx, taskA.ID)
	if err != nil {
		t.Fatalf("task stats: %v", err)
	}
	if stats.TaskID != taskA.ID || stats.Total != 3 || stats.Open != 1 || stats.TypeCount != 2 {
		t.Fatalf("task stats = %#v", stats)
	}
	if stats.BySeverity["critical"] != 1 || stats.BySeverity["high"] != 1 || stats.BySeverity["medium"] != 1 {
		t.Fatalf("by severity = %#v", stats.BySeverity)
	}
	if stats.ByStatus["new"] != 1 || stats.ByStatus["false_positive"] != 1 || stats.ByStatus["fixed"] != 1 {
		t.Fatalf("by status = %#v", stats.ByStatus)
	}
	if stats.BySource["scan"] != 2 || stats.BySource["verify"] != 1 {
		t.Fatalf("by source = %#v", stats.BySource)
	}
	if len(stats.TopTypes) != 2 || stats.TopTypes[0].Key != "SQL 注入" || stats.TopTypes[0].Count != 2 {
		t.Fatalf("top types = %#v", stats.TopTypes)
	}
	if len(stats.TopURLs) != 2 || stats.TopURLs[0].Key != "http://a.test/app/login" || stats.TopURLs[0].Count != 2 {
		t.Fatalf("top urls = %#v", stats.TopURLs)
	}

	// 不传 task_id 时与列表默认口径一致：统计最新任务（taskB）。
	all, err := st.FindingsStats(ctx, "")
	if err != nil {
		t.Fatalf("default stats: %v", err)
	}
	if all.Total != 1 || all.Open != 1 || all.TypeCount != 1 {
		t.Fatalf("default stats = %#v", all)
	}
	if all.BySeverity["low"] != 1 || all.BySource["import"] != 1 {
		t.Fatalf("default grouping = %#v / %#v", all.BySeverity, all.BySource)
	}

	detail, err := st.GetVulnerability(ctx, detailID)
	if err != nil {
		t.Fatalf("get finding: %v", err)
	}
	if detail.Description != "注入详情" || detail.Solution != "参数化查询" ||
		len(detail.Reference) != 1 || len(detail.Tags) != 1 || detail.Source != "scan" {
		t.Fatalf("detail = %#v", detail)
	}

	if _, err := st.GetVulnerability(ctx, uuid.NewString()); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing finding err = %v", err)
	}
}
