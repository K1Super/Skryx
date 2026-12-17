package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newGuardManager() *Manager {
	return &Manager{
		sessionTTL:     12 * time.Hour,
		allowedHosts:   buildAllowedHosts("127.0.0.1", nil),
		allowedOrigins: buildAllowedOrigins([]string{"http://localhost:4000"}),
		now:            time.Now,
	}
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}

func TestHostGuardRejectsUnknownHost(t *testing.T) {
	manager := newGuardManager()
	handler := manager.hostGuard(okHandler())

	allowed := []string{"127.0.0.1:8082", "localhost:8082", "[::1]:8082"}
	for _, host := range allowed {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/api/scan/tasks", nil)
		req.Host = host
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK {
			t.Fatalf("host %q rejected with %d", host, recorder.Code)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "http://evil.example/api/scan/tasks", nil)
	req.Host = "evil.example"
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("unknown host status = %d, want 403", recorder.Code)
	}
}

func TestOriginGuardChecksMutatingRequests(t *testing.T) {
	manager := newGuardManager()
	handler := manager.originGuard(okHandler())

	cases := []struct {
		name   string
		method string
		host   string
		origin string
		want   int
	}{
		{"dashboard origin", http.MethodPost, "127.0.0.1:8082", "http://localhost:4000", http.StatusOK},
		{"same origin", http.MethodPost, "127.0.0.1:8082", "http://127.0.0.1:8082", http.StatusOK},
		{"cross site origin", http.MethodPost, "127.0.0.1:8082", "http://evil.example", http.StatusForbidden},
		{"no origin", http.MethodPost, "127.0.0.1:8082", "", http.StatusOK},
		{"safe method ignores origin", http.MethodGet, "127.0.0.1:8082", "http://evil.example", http.StatusOK},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			req := httptest.NewRequest(item.method, "http://"+item.host+"/api/scan/start", nil)
			req.Host = item.host
			if item.origin != "" {
				req.Header.Set("Origin", item.origin)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, req)
			if recorder.Code != item.want {
				t.Fatalf("status = %d, want %d", recorder.Code, item.want)
			}
		})
	}
}

func TestAuthGuardRequiresSession(t *testing.T) {
	manager := newGuardManager()
	handler := manager.authGuard(okHandler())

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8082/api/scan/tasks", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}

	public := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8082/health", nil)
	publicRecorder := httptest.NewRecorder()
	handler.ServeHTTP(publicRecorder, public)
	if publicRecorder.Code != http.StatusOK {
		t.Fatalf("public path status = %d, want 200", publicRecorder.Code)
	}
}

func TestSessionCookieFlags(t *testing.T) {
	manager := newGuardManager()

	httpReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8082/api/auth/login", nil)
	httpRecorder := httptest.NewRecorder()
	manager.SetSessionCookie(httpRecorder, httpReq, "token-value")
	cookie := sessionCookieFrom(t, httpRecorder)
	if cookie.Name != SessionCookieName {
		t.Fatalf("cookie name = %q", cookie.Name)
	}
	if !cookie.HttpOnly {
		t.Fatal("cookie must be HttpOnly")
	}
	if cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("SameSite = %v, want Strict", cookie.SameSite)
	}
	if cookie.Secure {
		t.Fatal("plain HTTP cookie must not require Secure, otherwise local deployment cannot persist it")
	}
	if cookie.MaxAge != int((12 * time.Hour).Seconds()) {
		t.Fatalf("MaxAge = %d", cookie.MaxAge)
	}

	httpsReq := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:8082/api/auth/login", nil)
	httpsRecorder := httptest.NewRecorder()
	manager.SetSessionCookie(httpsRecorder, httpsReq, "token-value")
	if !sessionCookieFrom(t, httpsRecorder).Secure {
		t.Fatal("HTTPS cookie must be Secure")
	}
}

func TestHostGuardRejectsEmptyHost(t *testing.T) {
	manager := newGuardManager()
	handler := manager.hostGuard(okHandler())

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8082/api/scan/tasks", nil)
	req.Host = ""
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("empty host status = %d, want 403", recorder.Code)
	}
}

func TestForwardedProtoOnlyFromTrustedProxy(t *testing.T) {
	manager := newGuardManager()
	manager.trustedProxies = buildTrustedProxies([]string{"127.0.0.1", "10.0.0.0/8"})

	trusted := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8082/", nil)
	trusted.RemoteAddr = "127.0.0.1:50000"
	trusted.Header.Set("X-Forwarded-Proto", "https")
	if !manager.isHTTPS(trusted) {
		t.Fatal("trusted proxy X-Forwarded-Proto should be honored")
	}

	untrusted := httptest.NewRequest(http.MethodGet, "http://192.0.2.10:8082/", nil)
	untrusted.RemoteAddr = "192.0.2.10:50000"
	untrusted.Header.Set("X-Forwarded-Proto", "https")
	if manager.isHTTPS(untrusted) {
		t.Fatal("untrusted proxy X-Forwarded-Proto must be ignored")
	}
}

func TestIsLoopbackHost(t *testing.T) {
	loopback := []string{"127.0.0.1", "localhost", "::1", "[::1]", "127.0.0.2"}
	for _, host := range loopback {
		if !IsLoopbackHost(host) {
			t.Fatalf("%q should be loopback", host)
		}
	}
	external := []string{"0.0.0.0", "::", "", "192.168.1.10", "scanner.local"}
	for _, host := range external {
		if IsLoopbackHost(host) {
			t.Fatalf("%q should not be loopback", host)
		}
	}
}

func sessionCookieFrom(t *testing.T, recorder *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	cookies := recorder.Result().Cookies()
	for _, cookie := range cookies {
		if cookie.Name == SessionCookieName {
			return cookie
		}
	}
	t.Fatalf("cookie %q not found", SessionCookieName)
	return nil
}
