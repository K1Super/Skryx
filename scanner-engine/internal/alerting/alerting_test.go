package alerting

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.uber.org/zap"
)

// TestAlertLifecycle 验证触发、去重、恢复与 webhook/dead-man 通知。
func TestAlertLifecycle(t *testing.T) {
	received := make([]map[string]interface{}, 0)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode webhook: %v", err)
		}
		received = append(received, payload)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	cfg := Config{
		Enabled: true, Interval: time.Minute,
		WebhookURL: server.URL, DeadManURL: server.URL,
		ShieldRequired: true, QueueBacklog: 10, EvidenceQuota: 100, EmptyAcquireMax: 5,
	}
	snapshot := Snapshot{
		ShieldReachable: false, QueueBacklog: 52, EvidenceBytes: 200,
		ShieldDropped: 3, PoolEmptyAcquire: 10,
	}
	runner := New(cfg, func(context.Context) (Snapshot, error) { return snapshot, nil }, zap.NewNop())
	ctx := context.Background()
	runner.Evaluate(ctx)

	status := runner.Status()
	if got := len(status.Firing); got != 3 {
		t.Fatalf("firing = %d, %#v", got, status.Firing)
	}
	seen := map[string]bool{}
	for _, alert := range status.Firing {
		seen[alert.Rule] = true
		if alert.Status != "firing" || alert.Summary == "" {
			t.Fatalf("alert = %#v", alert)
		}
	}
	for _, rule := range []string{"shield_unavailable", "queue_backlog", "evidence_quota"} {
		if !seen[rule] {
			t.Fatalf("missing rule %s in %#v", rule, status.Firing)
		}
	}
	eventRules := map[string]bool{}
	for _, payload := range received {
		if rule, ok := payload["rule"].(string); ok {
			eventRules[rule] = true
		}
	}
	for _, rule := range []string{"shield_event_dropped", "db_pool_exhausted"} {
		if !eventRules[rule] {
			t.Fatalf("missing event alert %s in %#v", rule, received)
		}
	}

	// 相同快照不应重复触发。
	before := len(received)
	runner.Evaluate(ctx)
	if len(runner.Status().Firing) != 3 {
		t.Fatal("firing must stay stable")
	}
	if len(received) != before+1 {
		t.Fatalf("仅应发送 dead-man 心跳，received delta = %d", len(received)-before)
	}

	// 恢复后触发 resolved 通知。
	snapshot = Snapshot{ShieldReachable: true, QueueBacklog: 0, EvidenceBytes: 0}
	runner.Evaluate(ctx)
	status = runner.Status()
	if len(status.Firing) != 0 {
		t.Fatalf("firing after recovery = %#v", status.Firing)
	}
	resolved := 0
	heartbeats := 0
	for _, payload := range received {
		if payload["component"] == "skryx-control-plane" {
			heartbeats++
			continue
		}
		if payload["status"] == "resolved" {
			resolved++
		}
	}
	if resolved != 3 || heartbeats != 3 {
		t.Fatalf("resolved = %d, heartbeats = %d", resolved, heartbeats)
	}
}

// TestShieldUnavailableOnlyAfterSeen 验证未配置强制要求且从未可达时不告警。
func TestShieldUnavailableOnlyAfterSeen(t *testing.T) {
	runner := New(Config{Enabled: true, Interval: time.Minute, ShieldRequired: false},
		func(context.Context) (Snapshot, error) { return Snapshot{ShieldReachable: false}, nil },
		zap.NewNop())
	runner.Evaluate(context.Background())
	if len(runner.Status().Firing) != 0 {
		t.Fatalf("firing = %#v", runner.Status().Firing)
	}

	reachable := true
	runner = New(Config{Enabled: true, Interval: time.Minute, ShieldRequired: false},
		func(context.Context) (Snapshot, error) { return Snapshot{ShieldReachable: reachable}, nil },
		zap.NewNop())
	runner.Evaluate(context.Background())
	reachable = false
	runner.Evaluate(context.Background())
	if len(runner.Status().Firing) != 1 {
		t.Fatalf("firing = %#v", runner.Status().Firing)
	}
}
