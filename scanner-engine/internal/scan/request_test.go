package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"

	"skryx/scanner/internal/config"
	tplindex "skryx/scanner/internal/templates"
)

func writeTestTemplate(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newTestService(t *testing.T) *Service {
	t.Helper()
	root := t.TempDir()
	customDir := filepath.Join(root, "custom")
	officialDir := filepath.Join(root, "official")

	writeTestTemplate(t, filepath.Join(customDir, "xss.yaml"), `id: custom-xss
info:
  name: Reflected XSS
  severity: high
  tags:
    - xss
http:
  - method: GET
    path:
      - "{{BaseURL}}/hello"
`)
	writeTestTemplate(t, filepath.Join(officialDir, "http", "cves", "CVE-2021-1.yaml"), `id: CVE-2021-1
info:
  name: Test SQLi
  severity: critical
  tags:
    - sqli
http:
  - method: GET
    path:
      - "{{BaseURL}}/login"
`)
	writeTestTemplate(t, filepath.Join(officialDir, "dns", "dns-test.yaml"), `id: dns-test
info:
  name: DNS Test
  severity: low
  tags:
    - dns
dns:
  - name: "{{FQDN}}"
    type: A
`)

	index := tplindex.Build(customDir, officialDir, filepath.Join(root, "cache", "index.json"), zap.NewNop())
	return &Service{
		cfg: &config.Config{
			TemplatesDir:         customDir,
			OfficialTemplatesDir: officialDir,
			MaxDepth:             3,
			Timeout:              10,
			Concurrency:          500,
		},
		templateIndex: index,
		log:           zap.NewNop(),
	}
}

func TestParseScanRequestTemplateSets(t *testing.T) {
	eng := newTestService(t)

	officialDefault, err := eng.parseScanRequest(map[string]interface{}{
		"target":      "http://example.com",
		"templateSet": "official",
	})
	if err != nil {
		t.Fatal(err)
	}
	if officialDefault.templateSet != "official" {
		t.Fatalf("templateSet = %q", officialDefault.templateSet)
	}
	if len(officialDefault.severities) != 2 || officialDefault.severities[0] != "critical" || officialDefault.severities[1] != "high" {
		t.Fatalf("default severities = %#v", officialDefault.severities)
	}

	official, err := eng.parseScanRequest(map[string]interface{}{
		"target":      "http://example.com",
		"templateSet": "official",
		"tags":        []interface{}{"SQLI"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if official.templateDir != filepath.Join(eng.cfg.OfficialTemplatesDir, "http") {
		t.Fatalf("templateDir = %q", official.templateDir)
	}
	if len(official.tags) != 1 || official.tags[0] != "sqli" {
		t.Fatalf("tags = %#v", official.tags)
	}
	if official.templateSet != "official" {
		t.Fatalf("templateSet = %q", official.templateSet)
	}

	defaultRequest, err := eng.parseScanRequest(map[string]interface{}{"target": "http://example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if defaultRequest.templateDir != filepath.Join(eng.cfg.OfficialTemplatesDir, "http") || defaultRequest.templateSet != "official" {
		t.Fatalf("default templateDir = %q", defaultRequest.templateDir)
	}

	custom, err := eng.parseScanRequest(map[string]interface{}{
		"target":      "http://example.com",
		"templateSet": "custom",
	})
	if err != nil {
		t.Fatal(err)
	}
	if custom.templateDir != eng.cfg.TemplatesDir || custom.templateSet != "custom" {
		t.Fatalf("custom templateDir = %q", custom.templateDir)
	}
}

func TestParseScanRequestTemplateKeys(t *testing.T) {
	eng := newTestService(t)

	selected, err := eng.parseScanRequest(map[string]interface{}{
		"target":       "http://example.com",
		"templateKeys": []interface{}{"custom:custom-xss"},
		"tags":         []interface{}{"xss"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(selected.templateFiles) != 1 {
		t.Fatalf("templateFiles = %#v", selected.templateFiles)
	}
	if len(selected.tags) != 0 {
		t.Fatalf("explicit template selection must clear tag filters")
	}
	if selected.templateSet != "selected" || len(selected.templateKeys) != 1 {
		t.Fatalf("template snapshot = %q %#v", selected.templateSet, selected.templateKeys)
	}

	if _, err := eng.parseScanRequest(map[string]interface{}{
		"target":       "http://example.com",
		"templateKeys": []interface{}{"missing"},
	}); err == nil || !strings.Contains(err.Error(), "模板不存在") {
		t.Fatalf("missing key error = %v", err)
	}

	if _, err := eng.parseScanRequest(map[string]interface{}{
		"target":       "http://example.com",
		"templateKeys": []interface{}{"official:dns-test"},
	}); err == nil || !strings.Contains(err.Error(), "仅支持 HTTP") {
		t.Fatalf("non-http error = %v", err)
	}

	if _, err := eng.parseScanRequest(map[string]interface{}{
		"target":      "http://example.com",
		"templateSet": "unknown",
	}); err == nil || !strings.Contains(err.Error(), "templateSet") {
		t.Fatalf("invalid set error = %v", err)
	}

	if _, err := eng.parseScanRequest(map[string]interface{}{"target": "  "}); err == nil {
		t.Fatalf("empty target must fail")
	}
}

func TestParseScanRequestScopeAndConcurrency(t *testing.T) {
	eng := newTestService(t)

	request, err := eng.parseScanRequest(map[string]interface{}{
		"target":       "http://example.com",
		"scope":        []interface{}{"/app/", "api"},
		"excludePaths": []interface{}{"/app/logout"},
		"concurrency":  128,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(request.scope) != 2 || request.scope[0] != "/app" || request.scope[1] != "/api" {
		t.Fatalf("scope = %#v", request.scope)
	}
	if len(request.excludePaths) != 1 || request.excludePaths[0] != "/app/logout" {
		t.Fatalf("exclude = %#v", request.excludePaths)
	}
	if request.concurrency != 128 {
		t.Fatalf("concurrency = %d", request.concurrency)
	}

	if _, err := eng.parseScanRequest(map[string]interface{}{
		"target":      "http://example.com",
		"concurrency": 5000,
	}); err == nil || !strings.Contains(err.Error(), "并发数") {
		t.Fatalf("invalid concurrency error = %v", err)
	}
	if _, err := eng.parseScanRequest(map[string]interface{}{
		"target": "http://example.com",
		"scope":  []interface{}{"/admin?x=1"},
	}); err == nil || !strings.Contains(err.Error(), "扫描范围") {
		t.Fatalf("invalid scope error = %v", err)
	}
}

func TestParseScanRequestRequiresAuthorization(t *testing.T) {
	eng := newTestService(t)
	eng.authorizer = stubChecker{}
	if _, err := eng.parseScanRequest(map[string]interface{}{
		"target": "http://example.com",
	}); err == nil || !strings.Contains(err.Error(), "authzId") {
		t.Fatalf("missing authzId error = %v", err)
	}
	if _, err := eng.parseScanRequest(map[string]interface{}{
		"target":  "http://example.com",
		"authzId": "11111111-1111-1111-1111-111111111111",
	}); err != nil {
		t.Fatalf("valid authzId rejected: %v", err)
	}
}

type stubChecker struct{}

func (stubChecker) Check(context.Context, string, string) error { return nil }

func TestNormalizeHelpers(t *testing.T) {
	tags, err := normalizeTags([]string{" XSS ", "xss", "sqli", ""})
	if err != nil {
		t.Fatal(err)
	}
	if len(tags) != 2 || tags[0] != "xss" || tags[1] != "sqli" {
		t.Fatalf("tags = %#v", tags)
	}
	if _, err := normalizeTags([]string{"bad tag"}); err == nil {
		t.Fatalf("invalid tag must fail")
	}

	severities, err := normalizeSeverities([]string{"CRITICAL", "critical", "high"})
	if err != nil {
		t.Fatal(err)
	}
	if len(severities) != 2 {
		t.Fatalf("severities = %#v", severities)
	}
	if _, err := normalizeSeverities([]string{"severe"}); err == nil {
		t.Fatalf("invalid severity must fail")
	}

	keys := normalizeKeys([]string{" a ", "a", "", "b"})
	if len(keys) != 2 {
		t.Fatalf("keys = %#v", keys)
	}
}

func TestSplitTargetsAndHeaders(t *testing.T) {
	targets := splitTargets("http://a.com\nhttp://b.com,10.0.0.1;localhost")
	if len(targets) != 4 {
		t.Fatalf("targets = %#v", targets)
	}

	headers, err := parseHeaders(map[string]interface{}{
		"headers": `{"X-Test":"1","Accept":"*/*"}`,
		"cookies": "session=abc",
	})
	if err != nil {
		t.Fatalf("parseHeaders: %v", err)
	}
	if headers["X-Test"] != "1" || headers["Cookie"] != "session=abc" {
		t.Fatalf("headers = %#v", headers)
	}

	if _, err := parseHeaders(map[string]interface{}{
		"headers": `{"X-Test":"value\r\nInjected: 1"}`,
	}); err == nil {
		t.Fatal("parseHeaders should reject CRLF in header values")
	}
	if _, err := parseHeaders(map[string]interface{}{
		"headers": `{"Bad Header":"value"}`,
	}); err == nil {
		t.Fatal("parseHeaders should reject invalid header names")
	}
}
