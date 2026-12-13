package engine

import (
	"reflect"
	"testing"
)

func TestFilterScanURLs(t *testing.T) {
	target := "http://example.com/"
	discovered := []string{
		"http://example.com/admin",
		"http://example.com/admin/users",
		"http://example.com/administrator",
		"http://example.com/public/page",
		"http://example.com/admin/private",
		"not-a-url",
		"http://example.com/admin",
	}

	got := filterScanURLs(target, discovered, []string{"/admin"}, []string{"/admin/private"})
	want := []string{
		"http://example.com/",
		"http://example.com/admin",
		"http://example.com/admin/users",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filtered = %#v, want %#v", got, want)
	}
}

func TestFilterScanURLsWithoutFilters(t *testing.T) {
	target := "http://example.com/root"
	got := filterScanURLs(target, []string{"http://example.com/a", "http://example.com/root"}, nil, nil)
	want := []string{"http://example.com/root", "http://example.com/a"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filtered = %#v, want %#v", got, want)
	}
}

func TestFilterScanURLsCrossHost(t *testing.T) {
	target := "http://example.com/"
	discovered := []string{
		"http://example.com/a",
		"http://evil.example.net/a",
		"https://example.com/a",
		"http://example.com:9090/a",
	}
	got := filterScanURLs(target, discovered, nil, nil)
	want := []string{"http://example.com/", "http://example.com/a"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filtered = %#v, want %#v", got, want)
	}

	bare := filterScanURLs("10.0.0.5", []string{"http://10.0.0.5/admin"}, nil, nil)
	if len(bare) != 2 {
		t.Fatalf("bare host filtered = %#v", bare)
	}
}

func TestMatchesPathPrefixBoundary(t *testing.T) {
	if !matchesPathPrefix("/admin/users", []string{"/admin"}) {
		t.Fatal("/admin must match /admin/users")
	}
	if matchesPathPrefix("/administrator", []string{"/admin"}) {
		t.Fatal("/admin must not match /administrator")
	}
	if !matchesPathPrefix("/any", []string{"/"}) {
		t.Fatal("root prefix must match all paths")
	}
}

func TestNormalizePathPrefixes(t *testing.T) {
	got, err := normalizePathPrefixes([]string{"admin/", " /admin ", "/api/v1", ""}, "扫描范围")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/admin", "/api/v1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("prefixes = %#v, want %#v", got, want)
	}
	if _, err := normalizePathPrefixes([]string{"/admin?x=1"}, "扫描范围"); err == nil {
		t.Fatal("query string must be rejected")
	}
}
