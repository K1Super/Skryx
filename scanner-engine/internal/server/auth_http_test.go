package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"skryx/scanner/internal/auth"
	"skryx/scanner/internal/store"
)

// newTestDatabaseDSN 在独立数据库中执行迁移并返回连接串；未设置管理连接串时跳过。
func newTestDatabaseDSN(t *testing.T) string {
	t.Helper()
	adminDSN := os.Getenv("SKX_TEST_PG_DSN")
	if adminDSN == "" {
		adminDSN = os.Getenv("SKX_TEST_PG_ADMIN_DSN")
	}
	if adminDSN == "" {
		t.Skip("SKX_TEST_PG_DSN not set; skipping PostgreSQL integration tests")
	}

	ctx := context.Background()
	admin, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatalf("connect admin database: %v", err)
	}
	dbName := fmt.Sprintf("skryx_http_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+dbName); err != nil {
		_ = admin.Close(ctx)
		t.Fatalf("create test database: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, _ = admin.Exec(cleanupCtx, "DROP DATABASE "+dbName+" WITH (FORCE)")
		_ = admin.Close(cleanupCtx)
	})

	parsed, err := pgx.ParseConfig(adminDSN)
	if err != nil {
		t.Fatalf("parse admin dsn: %v", err)
	}
	target := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(parsed.User, parsed.Password),
		Host:     net.JoinHostPort(parsed.Host, strconv.Itoa(int(parsed.Port))),
		Path:     dbName,
		RawQuery: "sslmode=disable",
	}

	if err := store.Migrate(ctx, target.String()); err != nil {
		t.Fatalf("migrate auth test database: %v", err)
	}
	return target.String()
}

// newTestAuthManager 在独立数据库中创建认证实例；未设置管理连接串时跳过。
func newTestAuthManager(t *testing.T) *auth.Manager {
	t.Helper()
	dsn := newTestDatabaseDSN(t)
	manager, err := auth.New(context.Background(), auth.Options{
		DSN:         dsn,
		BindHost:    "127.0.0.1",
		SessionTTL:  time.Hour,
		MaxAttempts: 5,
		Lockout:     time.Minute,
	}, zap.NewNop())
	if err != nil {
		t.Fatalf("new auth manager: %v", err)
	}
	t.Cleanup(manager.Close)
	return manager
}

func newAuthTestServer(t *testing.T) http.Handler {
	t.Helper()
	manager := newTestAuthManager(t)
	server := &Server{auth: manager, log: zap.NewNop()}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth/status", server.handleAuthStatus)
	mux.HandleFunc("/api/auth/setup", server.handleAuthSetup)
	mux.HandleFunc("/api/auth/login", server.handleAuthLogin)
	mux.HandleFunc("/api/auth/logout", server.handleAuthLogout)
	mux.HandleFunc("/api/auth/password", server.handleAuthPassword)
	mux.HandleFunc("/api/protected", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	return manager.Middleware(mux)
}

func doAuthRequest(t *testing.T, handler http.Handler, method, target, body string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}

func responseCookie(t *testing.T, recorder *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == auth.SessionCookieName {
			return cookie
		}
	}
	t.Fatalf("session cookie not found, status=%d body=%s", recorder.Code, recorder.Body.String())
	return nil
}

func decodeAuthBody(t *testing.T, recorder *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var payload map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v body=%s", err, recorder.Body.String())
	}
	return payload
}

func TestAuthHTTPFlow(t *testing.T) {
	handler := newAuthTestServer(t)
	const base = "http://127.0.0.1:8082"

	if recorder := doAuthRequest(t, handler, http.MethodGet, base+"/api/protected", "", nil); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("protected without session = %d, want 401", recorder.Code)
	}

	statusRecorder := doAuthRequest(t, handler, http.MethodGet, base+"/api/auth/status", "", nil)
	if statusRecorder.Code != http.StatusOK {
		t.Fatalf("status = %d", statusRecorder.Code)
	}
	status := decodeAuthBody(t, statusRecorder)
	if status["initialized"] != false || status["authenticated"] != false {
		t.Fatalf("unexpected initial status: %#v", status)
	}

	setup := doAuthRequest(t, handler, http.MethodPost, base+"/api/auth/setup",
		`{"username":"admin","password":"Skryx-Strong-Pass-2026"}`, nil)
	if setup.Code != http.StatusCreated {
		t.Fatalf("setup = %d body=%s", setup.Code, setup.Body.String())
	}
	cookies := []*http.Cookie{responseCookie(t, setup)}

	statusRecorder = doAuthRequest(t, handler, http.MethodGet, base+"/api/auth/status", "", cookies)
	status = decodeAuthBody(t, statusRecorder)
	if status["authenticated"] != true || status["username"] != "admin" {
		t.Fatalf("unexpected authenticated status: %#v", status)
	}

	duplicate := doAuthRequest(t, handler, http.MethodPost, base+"/api/auth/setup",
		`{"username":"other","password":"Skryx-Strong-Pass-2026"}`, nil)
	if duplicate.Code != http.StatusConflict {
		t.Fatalf("duplicate setup = %d, want 409", duplicate.Code)
	}

	badLogin := doAuthRequest(t, handler, http.MethodPost, base+"/api/auth/login",
		`{"username":"admin","password":"wrong-password-value"}`, nil)
	if badLogin.Code != http.StatusUnauthorized {
		t.Fatalf("bad login = %d, want 401", badLogin.Code)
	}

	login := doAuthRequest(t, handler, http.MethodPost, base+"/api/auth/login",
		`{"username":"admin","password":"Skryx-Strong-Pass-2026"}`, nil)
	if login.Code != http.StatusOK {
		t.Fatalf("login = %d body=%s", login.Code, login.Body.String())
	}
	loginCookies := []*http.Cookie{responseCookie(t, login)}

	if recorder := doAuthRequest(t, handler, http.MethodGet, base+"/api/protected", "", loginCookies); recorder.Code != http.StatusOK {
		t.Fatalf("protected with session = %d, want 200", recorder.Code)
	}

	crossSite := httptest.NewRequest(http.MethodPost, base+"/api/protected", strings.NewReader("{}"))
	crossSite.Header.Set("Origin", "http://evil.example")
	crossSite.AddCookie(loginCookies[0])
	crossSiteRecorder := httptest.NewRecorder()
	handler.ServeHTTP(crossSiteRecorder, crossSite)
	if crossSiteRecorder.Code != http.StatusForbidden {
		t.Fatalf("cross-site write = %d, want 403", crossSiteRecorder.Code)
	}

	rebinding := httptest.NewRequest(http.MethodGet, base+"/api/protected", nil)
	rebinding.Host = "evil.example"
	rebinding.AddCookie(loginCookies[0])
	rebindingRecorder := httptest.NewRecorder()
	handler.ServeHTTP(rebindingRecorder, rebinding)
	if rebindingRecorder.Code != http.StatusForbidden {
		t.Fatalf("rebinding host = %d, want 403", rebindingRecorder.Code)
	}

	logout := doAuthRequest(t, handler, http.MethodPost, base+"/api/auth/logout", "", loginCookies)
	if logout.Code != http.StatusOK {
		t.Fatalf("logout = %d", logout.Code)
	}
	if recorder := doAuthRequest(t, handler, http.MethodGet, base+"/api/protected", "", loginCookies); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("protected after logout = %d, want 401", recorder.Code)
	}
}
