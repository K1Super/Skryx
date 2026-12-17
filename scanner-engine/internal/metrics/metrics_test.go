package metrics

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// TestRegistryExposition 验证请求计数、状态码与直方图累计。
func TestRegistryExposition(t *testing.T) {
	registry := New()
	registry.ObserveHTTP("GET", "/api/findings", 200, 12*time.Millisecond)
	registry.ObserveHTTP("GET", "/api/findings", 500, 3*time.Millisecond)
	registry.ObserveHTTP("POST", "/api/shield/proposals", 201, 40*time.Millisecond)

	var buffer bytes.Buffer
	registry.Write(&buffer)
	text := buffer.String()

	for _, want := range []string{
		`skryx_http_requests_total{route="/api/findings",method="GET",status="200"} 1`,
		`skryx_http_requests_total{route="/api/findings",method="GET",status="500"} 1`,
		`skryx_http_requests_total{route="/api/shield/proposals",method="POST",status="201"} 1`,
		`skryx_http_request_duration_seconds_bucket{le="0.005"} 1`,
		`skryx_http_request_duration_seconds_bucket{le="0.025"} 2`,
		`skryx_http_request_duration_seconds_bucket{le="0.05"} 3`,
		`skryx_http_request_duration_seconds_bucket{le="+Inf"} 3`,
		`skryx_http_request_duration_seconds_count 3`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("metrics missing %q:\n%s", want, text)
		}
	}
}

// TestNilRegistryIsSafe 验证未初始化注册表不会 panic。
func TestNilRegistryIsSafe(t *testing.T) {
	var registry *Registry
	registry.ObserveHTTP("GET", "/", 200, time.Millisecond)
	registry.Write(&bytes.Buffer{})
}
