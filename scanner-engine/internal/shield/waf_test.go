package shield

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"skryx/scanner/models"
)

func TestBuildWAFAndAttackOutcome(t *testing.T) {
	engine, err := buildWAF(wafBuildConfig{
		PolicyID: "policy-1", Mode: "observe", ParanoiaLevel: 1,
		InboundThreshold: 5, OutboundThreshold: 4,
		RequestBodyLimit: 1 << 20, ResponseBodyLimit: 1 << 20,
	})
	if err != nil {
		t.Fatalf("build waf: %v", err)
	}
	if engine.ruleCount < minCRSRuleCount {
		t.Fatalf("rule count = %d", engine.ruleCount)
	}
	tx := transactionFor(engine.waf, "/search?q=1%27%20OR%20%271%27%3D%271")
	outcome := engine.finish(tx)
	if len(outcome.Rules) == 0 {
		t.Fatal("expected matched rules")
	}
	if !outcome.WouldBlock || outcome.InboundScore < 5 {
		t.Fatalf("outcome = %#v", outcome)
	}
}

func TestProxyBlocksMaliciousRequest(t *testing.T) {
	store := &fakeEventStore{}
	writer := NewEventWriter(store, zap.NewNop())
	writer.sampleRate = 1
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	writer.Start(ctx)

	hits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	proxy := NewProxy(writer, zap.NewNop())
	proxy.SetRoutes([]*models.ShieldRoute{{
		SiteID: uuid.NewString(), SiteName: "app", Hostname: "app.test", UpstreamURL: upstream.URL,
		Mode: "block", FailMode: "open", PolicyID: "policy-block", ParanoiaLevel: 1,
		InboundThreshold: 5, OutboundThreshold: 4, RequestBodyLimit: 1 << 20,
		ResponseBodyLimit: 1 << 20, PolicyVersion: 1,
	}})

	request := httptest.NewRequest(http.MethodGet,
		"http://app.test/search?q=1%27%20OR%20%271%27%3D%271", nil)
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	if hits != 0 {
		t.Fatalf("upstream must not be reached, hits = %d", hits)
	}
	if !strings.Contains(recorder.Body.String(), "blocked_by_waf") {
		t.Fatalf("body = %s", recorder.Body.String())
	}

	writer.Close(context.Background())
	if len(store.events) == 0 || store.events[0].Action != "blocked" {
		t.Fatalf("events = %#v", store.events)
	}
	if len(store.events[0].Rules) == 0 {
		t.Fatalf("blocked event missing rules: %#v", store.events[0])
	}
}

func TestProxyObservesMaliciousRequest(t *testing.T) {
	store := &fakeEventStore{}
	writer := NewEventWriter(store, zap.NewNop())
	writer.sampleRate = 1
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	writer.Start(ctx)

	hits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	proxy := NewProxy(writer, zap.NewNop())
	proxy.SetRoutes([]*models.ShieldRoute{{
		SiteID: uuid.NewString(), SiteName: "app", Hostname: "app.test", UpstreamURL: upstream.URL,
		Mode: "observe", FailMode: "open", PolicyID: "policy-observe", ParanoiaLevel: 1,
		InboundThreshold: 5, OutboundThreshold: 4, RequestBodyLimit: 1 << 20,
		ResponseBodyLimit: 1 << 20, PolicyVersion: 1,
	}})

	request := httptest.NewRequest(http.MethodGet,
		"http://app.test/search?q=1%27%20OR%20%271%27%3D%271", nil)
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || hits != 1 {
		t.Fatalf("status = %d, hits = %d", recorder.Code, hits)
	}

	writer.Close(context.Background())
	if len(store.events) == 0 || store.events[0].Action != "detected" {
		t.Fatalf("events = %#v", store.events)
	}
}

// TestProxyRollsBackWAFOnBuildFailure 验证新规则自检失败时保留旧 WAF 实例。
func TestProxyRollsBackWAFOnBuildFailure(t *testing.T) {
	proxy := NewProxy(nil, zap.NewNop())
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	valid := &models.ShieldRoute{
		SiteID: uuid.NewString(), SiteName: "app", Hostname: "app.test", UpstreamURL: upstream.URL,
		Mode: "observe", FailMode: "open", PolicyID: "policy-rollback", ParanoiaLevel: 1,
		InboundThreshold: 5, OutboundThreshold: 4, RequestBodyLimit: 1 << 20,
		ResponseBodyLimit: 1 << 20, PolicyVersion: 1,
	}
	proxy.SetRoutes([]*models.ShieldRoute{valid})
	old := (*proxy.routes.Load())["app.test"]
	if old == nil || old.waf == nil {
		t.Fatalf("initial route = %#v", old)
	}

	broken := *valid
	broken.RuleExclusions = []string{"not-a-number"}
	proxy.SetRoutes([]*models.ShieldRoute{&broken})
	current := (*proxy.routes.Load())["app.test"]
	if current == nil || current.waf != old.waf || current.wafErr != nil {
		t.Fatalf("expected rollback to old WAF, current = %#v", current)
	}
}

// TestProxyBlockModeFallsBackWhenWAFUnavailable 验证阻断站点 fail-closed 返回 503。
func TestProxyBlockModeFallsBackWhenWAFUnavailable(t *testing.T) {
	writer := NewEventWriter(&fakeEventStore{}, zap.NewNop())
	proxy := NewProxy(writer, zap.NewNop())
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	proxy.SetRoutes([]*models.ShieldRoute{{
		SiteID: uuid.NewString(), SiteName: "app", Hostname: "app.test", UpstreamURL: upstream.URL,
		Mode: "block", FailMode: "closed", PolicyID: "policy-bad", ParanoiaLevel: 1,
		InboundThreshold: 5, OutboundThreshold: 4, RequestBodyLimit: 1 << 20,
		ResponseBodyLimit: 1 << 20, PolicyVersion: 1,
		RuleExclusions: []string{"not-a-number"},
	}})
	// WAF 构建失败：阻断站点 fail-closed。
	item := (*proxy.routes.Load())["app.test"]
	if item == nil || item.wafErr == nil {
		t.Fatalf("expected waf error, item = %#v", item)
	}
	request := httptest.NewRequest(http.MethodGet, "http://app.test/", nil)
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d", recorder.Code)
	}
}
