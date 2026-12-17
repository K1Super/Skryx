package shield

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"skryx/scanner/models"
)

func newTestRoute(t *testing.T, upstream string, limit int64, rateLimit int) *models.ShieldRoute {
	t.Helper()
	return &models.ShieldRoute{
		SiteID: uuid.NewString(), SiteName: "app", Hostname: "app.test",
		UpstreamURL: upstream, Mode: "observe", RequestBodyLimit: limit, RateLimitPerSecond: rateLimit,
	}
}

// TestProxyRoutesAndRewritesHeaders 验证 Host 路由、路径拼接与转发头重写。
func TestProxyRoutesAndRewritesHeaders(t *testing.T) {
	var received struct {
		Path       string
		Query      string
		Host       string
		XFF        string
		XFH        string
		XFP        string
		XOriginal  string
		XRequestID string
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Path = r.URL.Path
		received.Query = r.URL.RawQuery
		received.Host = r.Host
		received.XFF = r.Header.Get("X-Forwarded-For")
		received.XFH = r.Header.Get("X-Forwarded-Host")
		received.XFP = r.Header.Get("X-Forwarded-Proto")
		received.XOriginal = r.Header.Get("X-Original-URL")
		received.XRequestID = r.Header.Get("X-Request-ID")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	proxy := NewProxy(nil, zap.NewNop())
	proxy.SetRoutes([]*models.ShieldRoute{newTestRoute(t, upstream.URL+"/base", 1024, 0)})

	request := httptest.NewRequest(http.MethodGet, "http://app.test/users?q=1", nil)
	request.Header.Set("X-Forwarded-For", "1.2.3.4")
	request.Header.Set("X-Original-URL", "/admin")
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	if received.Path != "/base/users" || received.Query != "q=1" {
		t.Fatalf("upstream path = %q?%q", received.Path, received.Query)
	}
	if received.Host != strings.TrimPrefix(upstream.URL, "http://") {
		t.Fatalf("upstream host = %q", received.Host)
	}
	if received.XFF == "1.2.3.4" || received.XFF == "" {
		t.Fatalf("X-Forwarded-For not rewritten: %q", received.XFF)
	}
	if received.XFH != "app.test" || received.XFP != "http" {
		t.Fatalf("forwarded headers = %q %q", received.XFH, received.XFP)
	}
	if received.XOriginal != "" {
		t.Fatalf("X-Original-URL must be stripped: %q", received.XOriginal)
	}
	if received.XRequestID == "" {
		t.Fatal("X-Request-ID missing")
	}
}

func TestProxyRejectsUnknownHost(t *testing.T) {
	proxy := NewProxy(nil, zap.NewNop())
	request := httptest.NewRequest(http.MethodGet, "http://unknown.test/", nil)
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusMisdirectedRequest {
		t.Fatalf("status = %d", recorder.Code)
	}
	if !strings.Contains(recorder.Body.String(), "unknown_host") {
		t.Fatalf("body = %s", recorder.Body.String())
	}
}

func TestProxyRequestBodyLimit(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	proxy := NewProxy(nil, zap.NewNop())
	proxy.SetRoutes([]*models.ShieldRoute{newTestRoute(t, upstream.URL, 1024, 0)})

	payload := bytes.Repeat([]byte("a"), 2048)
	request := httptest.NewRequest(http.MethodPost, "http://app.test/upload", bytes.NewReader(payload))
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
}

func TestProxyRateLimit(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	proxy := NewProxy(nil, zap.NewNop())
	proxy.SetRoutes([]*models.ShieldRoute{newTestRoute(t, upstream.URL, 1<<20, 1)})

	first := httptest.NewRecorder()
	proxy.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "http://app.test/", nil))
	if first.Code != http.StatusOK {
		t.Fatalf("first status = %d", first.Code)
	}
	second := httptest.NewRecorder()
	proxy.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "http://app.test/", nil))
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("second status = %d", second.Code)
	}
}

// TestEventWriterSamplesAndFlushes 验证通过事件采样与批量落库。
func TestEventWriterSamplesAndFlushes(t *testing.T) {
	store := &fakeEventStore{}
	writer := NewEventWriter(store, zap.NewNop())
	writer.sampleRate = 0 // 丢弃全部通过事件
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	writer.Start(ctx)
	writer.Record(&models.ShieldEvent{Action: "pass", SiteID: "site"})
	writer.Record(&models.ShieldEvent{Action: "blocked", SiteID: "site"})
	writer.Close(context.Background())
	if len(store.events) != 1 || store.events[0].Action != "blocked" {
		t.Fatalf("events = %#v", store.events)
	}
}

type fakeEventStore struct {
	events []*models.ShieldEvent
}

func (f *fakeEventStore) InsertShieldEvents(_ context.Context, events []*models.ShieldEvent) error {
	f.events = append(f.events, events...)
	return nil
}
