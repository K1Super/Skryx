package shield

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"skryx/scanner/models"
)

func newBenchRoute(upstream, mode string) *models.ShieldRoute {
	return &models.ShieldRoute{
		SiteID: uuid.NewString(), SiteName: "bench", Hostname: "bench.test", UpstreamURL: upstream,
		Mode: mode, FailMode: "open", PolicyID: "bench-policy", ParanoiaLevel: 1,
		InboundThreshold: 5, OutboundThreshold: 4, RequestBodyLimit: 1 << 20,
		ResponseBodyLimit: 1 << 20, PolicyVersion: 1,
	}
}

// BenchmarkProxyPassthrough 测量无 WAF 时的反向代理开销。
func BenchmarkProxyPassthrough(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	proxy := NewProxy(nil, zap.NewNop())
	proxy.SetMetrics(NewMetrics())
	route := newBenchRoute(upstream.URL, "observe")
	route.PolicyID = ""
	proxy.SetRoutes([]*models.ShieldRoute{route})

	b.ReportAllocs()
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		recorder := httptest.NewRecorder()
		proxy.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet,
			"http://bench.test/api/items?page=1", nil))
		if recorder.Code != http.StatusOK {
			b.Fatalf("status = %d", recorder.Code)
		}
	}
}

// BenchmarkProxyWAFObserve 测量 CRS PL1 观察模式下的正常请求附加延迟。
func BenchmarkProxyWAFObserve(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	proxy := NewProxy(nil, zap.NewNop())
	proxy.SetMetrics(NewMetrics())
	proxy.SetRoutes([]*models.ShieldRoute{newBenchRoute(upstream.URL, "observe")})

	b.ReportAllocs()
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		recorder := httptest.NewRecorder()
		proxy.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet,
			"http://bench.test/api/items?page=1", nil))
		if recorder.Code != http.StatusOK {
			b.Fatalf("status = %d", recorder.Code)
		}
	}
}

// BenchmarkProxyWAFBlock 测量阻断模式识别 SQLi 并拒绝的耗时（不触达上游）。
func BenchmarkProxyWAFBlock(b *testing.B) {
	proxy := NewProxy(nil, zap.NewNop())
	proxy.SetMetrics(NewMetrics())
	proxy.SetRoutes([]*models.ShieldRoute{newBenchRoute("http://127.0.0.1:9", "block")})

	b.ReportAllocs()
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		recorder := httptest.NewRecorder()
		proxy.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet,
			"http://bench.test/search?q=1%27%20OR%20%271%27%3D%271", nil))
		if recorder.Code != http.StatusForbidden {
			b.Fatalf("status = %d", recorder.Code)
		}
	}
}

// BenchmarkProxyWAFParallel 用并发客户端测量观察模式的吞吐与延迟。
func BenchmarkProxyWAFParallel(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	proxy := NewProxy(nil, zap.NewNop())
	proxy.SetMetrics(NewMetrics())
	proxy.SetRoutes([]*models.ShieldRoute{newBenchRoute(upstream.URL, "observe")})

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			recorder := httptest.NewRecorder()
			proxy.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet,
				"http://bench.test/api/items?page=1", nil))
			if recorder.Code != http.StatusOK {
				b.Errorf("status = %d", recorder.Code)
				return
			}
		}
	})
}

// BenchmarkTLSEngineGetCertificate 测量静态证书缓存命中时的 SNI 选择开销。
func BenchmarkTLSEngineGetCertificate(b *testing.B) {
	dir := b.TempDir()
	writeTestCert(b, dir, "bench.test")
	route := newBenchRoute("http://127.0.0.1:9", "observe")
	route.TLSMode = "static"
	proxy := NewProxy(nil, zap.NewNop())
	proxy.SetRoutes([]*models.ShieldRoute{route})
	engine := NewTLSEngine(dir, nil, proxy, NewMetrics(), zap.NewNop())
	engine.Refresh()

	hello := &tls.ClientHelloInfo{ServerName: "bench.test"}
	b.ReportAllocs()
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		if _, err := engine.GetCertificate(hello); err != nil {
			b.Fatalf("certificate: %v", err)
		}
	}
}
