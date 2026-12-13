package report

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skryx/scanner/models"
)

func testSnapshot() *models.ScanReport {
	started := time.Date(2026, 12, 10, 10, 0, 0, 0, time.Local)
	completed := started.Add(75 * time.Second)
	task := &models.ScanTask{
		ID:          "task-1",
		Name:        "Security Scan",
		Target:      "http://127.0.0.1:9000/app",
		TargetType:  "web",
		Status:      "completed",
		CreatedAt:   started,
		StartedAt:   started,
		CompletedAt: completed,
		Statistics:  &models.TaskStatistics{TotalURLs: 10, ScannedURLs: 8, VulnCount: 3},
	}
	vulns := []*models.Vulnerability{
		{ID: "v1", Type: "反射型 XSS", Category: "xss", Severity: "high", URL: "http://target/a", FoundAt: started},
		{ID: "v2", Type: "SQL 注入", Category: "injection", Severity: "critical", URL: "http://target/b", FoundAt: started},
		{ID: "v3", Type: "CSRF", Category: "", Severity: "medium", URL: "http://target/a", FoundAt: started},
	}
	return Build("report-1", "Security Scan 扫描报告", task, vulns, completed)
}

func TestBuildSummaryAndSorting(t *testing.T) {
	snapshot := testSnapshot()
	if snapshot.Summary.TotalCount != 3 {
		t.Fatalf("total = %d", snapshot.Summary.TotalCount)
	}
	if snapshot.Summary.CriticalCount != 1 || snapshot.Summary.HighCount != 1 || snapshot.Summary.MediumCount != 1 {
		t.Fatalf("summary = %#v", snapshot.Summary)
	}
	if snapshot.Vulnerabilities[0].Severity != "critical" {
		t.Fatalf("vulnerabilities must be severity sorted: %#v", snapshot.Vulnerabilities[0])
	}
	if snapshot.Summary.RiskScore != 7 {
		t.Fatalf("risk score = %v", snapshot.Summary.RiskScore)
	}
	if snapshot.Statistics.ScanDuration != "1m15s" {
		t.Fatalf("duration = %q", snapshot.Statistics.ScanDuration)
	}
	if snapshot.Statistics.VulnsByCategory["uncategorized"] != 1 {
		t.Fatalf("category stats = %#v", snapshot.Statistics.VulnsByCategory)
	}
	if len(snapshot.Statistics.TopAffectedURLs) != 2 {
		t.Fatalf("top urls = %#v", snapshot.Statistics.TopAffectedURLs)
	}
}

func TestBuildStatisticsRates(t *testing.T) {
	started := time.Now().Add(-time.Minute)
	task := &models.ScanTask{
		ID:          "task-rates",
		Target:      "http://target",
		Status:      "completed",
		StartedAt:   started,
		CompletedAt: started.Add(time.Minute),
		Statistics:  &models.TaskStatistics{TotalURLs: 10, ScannedURLs: 8, VulnCount: 3},
	}
	vulns := []*models.Vulnerability{
		{ID: "v1", Severity: "high", URL: "http://target/a", Status: "false_positive", FoundAt: started},
		{ID: "v2", Severity: "medium", URL: "http://target/b", Status: "confirmed", FoundAt: started},
		{ID: "v3", Severity: "low", URL: "http://target/c", Status: "unverified", FoundAt: started},
	}

	snapshot := Build("report-rates", "rates", task, vulns, time.Now())
	if snapshot.Statistics.VulnDensity != 0.38 {
		t.Fatalf("vuln density = %v, want 0.38", snapshot.Statistics.VulnDensity)
	}
	if snapshot.Statistics.FalsePositiveRate != 33.33 {
		t.Fatalf("false positive rate = %v, want 33.33", snapshot.Statistics.FalsePositiveRate)
	}
}

func TestNormalizeLegacySnapshot(t *testing.T) {
	snapshot := &models.ScanReport{
		Statistics: models.ReportStatistics{TotalScannedURLs: 8},
		Vulnerabilities: []*models.Vulnerability{
			{ID: "v1", Status: "false_positive"},
			{ID: "v2", Status: "confirmed"},
			{ID: "v3", Status: "confirmed"},
		},
	}
	Normalize(snapshot)
	if snapshot.Statistics.VulnDensity != 0.38 {
		t.Fatalf("density = %v", snapshot.Statistics.VulnDensity)
	}
	if snapshot.Statistics.FalsePositiveRate != 33.33 {
		t.Fatalf("false positive rate = %v", snapshot.Statistics.FalsePositiveRate)
	}
}

func TestHTMLRenderingAndEscaping(t *testing.T) {
	snapshot := testSnapshot()
	snapshot.Vulnerabilities[0].Evidence = `<script>alert("xss")</script>`
	output, err := HTML(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	html := string(output)
	if !strings.Contains(html, "Security Scan 扫描报告") || !strings.Contains(html, "严重") {
		t.Fatalf("html missing report content")
	}
	if strings.Contains(html, `<script>alert("xss")</script>`) {
		t.Fatalf("evidence must be escaped")
	}
	if !strings.Contains(html, "&lt;script&gt;") {
		t.Fatalf("escaped evidence not found")
	}
}

func TestRendererOverrideMissing(t *testing.T) {
	t.Setenv("SKX_PDF_RENDERER", filepath.Join(t.TempDir(), "missing.exe"))
	if _, err := findRenderer(); !errors.Is(err, ErrRendererUnavailable) {
		t.Fatalf("err = %v", err)
	}
}
