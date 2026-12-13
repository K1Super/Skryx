package templates

import (
	"os"
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

func writeTemplate(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func buildTestIndex(t *testing.T) (*Index, string) {
	t.Helper()
	root := t.TempDir()
	customDir := filepath.Join(root, "custom")
	officialDir := filepath.Join(root, "official")

	writeTemplate(t, filepath.Join(customDir, "xss.yaml"), `id: custom-xss
info:
  name: Reflected XSS
  author: Skryx
  severity: high
  description: reflected xss
  tags:
    - xss
    - owasp-top10
http:
  - method: GET
    path:
      - "{{BaseURL}}/hello"
`)
	writeTemplate(t, filepath.Join(officialDir, "http", "cves", "2021", "CVE-2021-1.yaml"), `id: CVE-2021-1
info:
  name: Test SQL Injection
  author:
    - alice
    - bob
  severity: critical
  description: sql injection template
  tags: sqli, cve
  classification:
    cwe-id: CWE-89
    cvss-score: 9.8
http:
  - method: POST
    path:
      - "{{BaseURL}}/login"
`)
	writeTemplate(t, filepath.Join(officialDir, "dns", "dns-test.yaml"), `id: dns-test
info:
  name: DNS Test
  author: carol
  severity: low
  description: dns template
  tags:
    - dns
dns:
  - name: "{{FQDN}}"
    type: A
`)
	writeTemplate(t, filepath.Join(officialDir, "workflows", "flow.yaml"), `workflows:
  - template: CVE-2021-1
`)

	cachePath := filepath.Join(root, "cache", "templates-index.json")
	return Build(customDir, officialDir, cachePath, zap.NewNop()), cachePath
}

func TestBuildAndFacets(t *testing.T) {
	index, _ := buildTestIndex(t)
	if index.Count() != 3 {
		t.Fatalf("Count = %d, want 3", index.Count())
	}
	facets := index.facets
	if facets.Sources["custom"] != 1 || facets.Sources["official"] != 2 {
		t.Fatalf("sources = %#v", facets.Sources)
	}
	if facets.Types["http"] != 2 || facets.Types["dns"] != 1 {
		t.Fatalf("types = %#v", facets.Types)
	}
	if facets.Severities["critical"] != 1 || facets.Severities["high"] != 1 || facets.Severities["low"] != 1 {
		t.Fatalf("severities = %#v", facets.Severities)
	}
}

func TestSearchFilters(t *testing.T) {
	index, _ := buildTestIndex(t)

	critical := index.Search(Query{Source: "official", Severities: []string{"critical"}})
	if critical.Total != 1 || critical.Data[0].ID != "CVE-2021-1" {
		t.Fatalf("critical filter total=%d data=%#v", critical.Total, critical.Data)
	}
	if critical.Data[0].CWE != "CWE-89" || critical.Data[0].CVSS != 9.8 {
		t.Fatalf("classification not parsed: %#v", critical.Data[0])
	}

	byTag := index.Search(Query{Tags: []string{"sqli"}})
	if byTag.Total != 1 || byTag.Data[0].Key != "official:CVE-2021-1" {
		t.Fatalf("tag filter total=%d", byTag.Total)
	}

	bySearch := index.Search(Query{Search: "alice"})
	if bySearch.Total != 1 {
		t.Fatalf("author search total=%d", bySearch.Total)
	}

	customOnly := index.Search(Query{Source: "custom"})
	if customOnly.Total != 1 || customOnly.Data[0].Key != "custom:custom-xss" {
		t.Fatalf("source filter total=%d", customOnly.Total)
	}

	firstPage := index.Search(Query{Page: 1, PageSize: 2})
	if len(firstPage.Data) != 2 || firstPage.Total != 3 {
		t.Fatalf("pagination data=%d total=%d", len(firstPage.Data), firstPage.Total)
	}
	if firstPage.Data[0].Severity != "critical" {
		t.Fatalf("entries must be severity sorted, first=%s", firstPage.Data[0].Severity)
	}
	secondPage := index.Search(Query{Page: 2, PageSize: 2})
	if len(secondPage.Data) != 1 {
		t.Fatalf("second page size=%d", len(secondPage.Data))
	}
}

func TestResolveAndLookup(t *testing.T) {
	index, _ := buildTestIndex(t)

	files, invalid, nonHTTP := index.Resolve([]string{
		"custom:custom-xss", "official:CVE-2021-1", "official:dns-test", "missing",
	})
	if len(files) != 2 {
		t.Fatalf("files = %#v", files)
	}
	if len(invalid) != 1 || invalid[0] != "missing" {
		t.Fatalf("invalid = %#v", invalid)
	}
	if len(nonHTTP) != 1 || nonHTTP[0] != "official:dns-test" {
		t.Fatalf("nonHTTP = %#v", nonHTTP)
	}

	entry, ok := index.LookupByID("CVE-2021-1")
	if !ok || entry.Source != "official" {
		t.Fatalf("LookupByID failed: %#v", entry)
	}
	if _, ok := index.LookupByID("not-exist"); ok {
		t.Fatalf("LookupByID should miss unknown id")
	}
}

func TestCacheRebuild(t *testing.T) {
	index, cachePath := buildTestIndex(t)
	if _, err := os.Stat(cachePath); err != nil {
		t.Fatalf("cache file not written: %v", err)
	}

	reloaded := Build(filepath.Join(filepath.Dir(filepath.Dir(cachePath)), "custom"),
		filepath.Join(filepath.Dir(filepath.Dir(cachePath)), "official"), cachePath, zap.NewNop())
	if reloaded.Count() != index.Count() {
		t.Fatalf("reloaded count = %d, want %d", reloaded.Count(), index.Count())
	}
	if _, ok := reloaded.LookupByID("CVE-2021-1"); !ok {
		t.Fatalf("cache reload lost entries")
	}
}
