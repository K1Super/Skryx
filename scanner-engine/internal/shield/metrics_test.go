package shield

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"skryx/scanner/models"
)

// TestMetricsExposition 验证计数、直方图累计与标签转义。
func TestMetricsExposition(t *testing.T) {
	metrics := NewMetrics()
	metrics.ObserveRequest(`app "one"`, "observe", "pass", 200, 3*time.Millisecond)
	metrics.ObserveRequest(`app "one"`, "observe", "blocked", 403, 12*time.Millisecond)
	metrics.ObserveRules([]models.ShieldRuleHit{{RuleID: 942100, Severity: "CRITICAL"}})
	metrics.ObserveRules([]models.ShieldRuleHit{{RuleID: 942100, Severity: "CRITICAL"}})
	metrics.ObserveTLS("unknown_sni")

	var buffer bytes.Buffer
	metrics.Write(&buffer)
	text := buffer.String()

	for _, want := range []string{
		`skryx_shield_requests_total{site="app \"one\"",mode="observe",action="pass"} 1`,
		`skryx_shield_requests_total{site="app \"one\"",mode="observe",action="blocked"} 1`,
		`skryx_shield_responses_total{status="200"} 1`,
		`skryx_shield_responses_total{status="403"} 1`,
		`skryx_shield_rule_hits_total{rule_id="942100",severity="CRITICAL"} 2`,
		`skryx_shield_request_duration_seconds_bucket{le="0.005"} 1`,
		`skryx_shield_request_duration_seconds_bucket{le="0.01"} 1`,
		`skryx_shield_request_duration_seconds_bucket{le="0.025"} 2`,
		`skryx_shield_request_duration_seconds_bucket{le="+Inf"} 2`,
		`skryx_shield_request_duration_seconds_count 2`,
		`skryx_shield_tls_handshakes_total{result="unknown_sni"} 1`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("metrics missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "skryx_shield_upstream_errors_total{site=") {
		t.Fatalf("4xx 不应计入上游错误:\n%s", text)
	}
}

// TestPlaneMetricsAndAdminAuth 验证管理口 /metrics 需要令牌且包含动态量。
func TestPlaneMetricsAndAdminAuth(t *testing.T) {
	plane := NewPlane(nil, &fakeEventStore{}, zap.NewNop())
	handler := AdminHandler("secret-token", plane, "test-version")

	unauthorized := httptest.NewRecorder()
	handler.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("未授权 status = %d", unauthorized.Code)
	}

	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("Authorization", "Bearer secret-token")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d", recorder.Code)
	}
	if contentType := recorder.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "text/plain") {
		t.Fatalf("content type = %q", contentType)
	}
	body := recorder.Body.String()
	for _, want := range []string{
		"skryx_shield_routes 0",
		"skryx_shield_tls_active 0",
		`skryx_shield_events_dropped_total{kind="hit"} 0`,
		"skryx_shield_degraded 0",
		"skryx_shield_event_queue_depth 0",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics missing %q:\n%s", want, body)
		}
	}
}
