package auth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"skryx/scanner/internal/shared/audit"
	"skryx/scanner/internal/store"
)

// newTestManager 在独立数据库中运行认证集成测试，结束后删除该数据库。
// 未设置 SKX_TEST_PG_DSN 时自动跳过，避免触碰真实业务库。
func newTestManager(t *testing.T, options Options) *Manager {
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

	dbName := fmt.Sprintf("skryx_auth_test_%d", time.Now().UnixNano())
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

	options.DSN = target.String()
	if options.BindHost == "" {
		options.BindHost = "127.0.0.1"
	}
	if options.SessionTTL == 0 {
		options.SessionTTL = time.Hour
	}
	if err := store.Migrate(ctx, options.DSN); err != nil {
		t.Fatalf("migrate auth test database: %v", err)
	}
	manager, err := New(ctx, options, zap.NewNop())
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	t.Cleanup(manager.Close)
	return manager
}

func requestWithToken(token string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8082/api/auth/status", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	return req
}

func TestManagerLifecycle(t *testing.T) {
	manager := newTestManager(t, Options{MaxAttempts: 5, Lockout: time.Minute})
	ctx := context.Background()
	meta := RequestMeta{RemoteAddr: "127.0.0.1:50000", UserAgent: "integration-test"}

	initialized, err := manager.Initialized(ctx)
	if err != nil || initialized {
		t.Fatalf("initialized = %v, err = %v", initialized, err)
	}

	const password = "Skryx-Strong-Pass-2026"
	token, err := manager.Setup(ctx, "admin", password, meta)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}

	if _, err := manager.Setup(ctx, "other", password, meta); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("second setup err = %v, want ErrAlreadyInitialized", err)
	}

	status, err := manager.Status(ctx, requestWithToken(token))
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if !status.Initialized || !status.Authenticated || status.Username != "admin" {
		t.Fatalf("unexpected status: %+v", status)
	}

	if _, err := manager.Login(ctx, "admin", "wrong-password-value", meta); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("login with wrong password err = %v", err)
	}

	secondToken, err := manager.Login(ctx, "admin", password, meta)
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	changeReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8082/api/auth/password", nil)
	changeReq.AddCookie(&http.Cookie{Name: SessionCookieName, Value: secondToken})
	if err := manager.ChangePassword(ctx, changeReq, "wrong-current-pass", "Another-Strong-Pass-2027"); !errors.Is(err, ErrCurrentPassword) {
		t.Fatalf("change password with wrong current err = %v", err)
	}

	const newPassword = "Another-Strong-Pass-2027"
	if err := manager.ChangePassword(ctx, changeReq, password, newPassword); err != nil {
		t.Fatalf("change password: %v", err)
	}
	statusAfterChange, err := manager.Status(ctx, requestWithToken(token))
	if err != nil {
		t.Fatalf("status after password change: %v", err)
	}
	if statusAfterChange.Authenticated {
		t.Fatal("previous session must be revoked after password change")
	}
	if _, err := manager.Login(ctx, "admin", password, meta); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("old password still valid, err = %v", err)
	}
	if _, err := manager.Login(ctx, "admin", newPassword, meta); err != nil {
		t.Fatalf("login with new password: %v", err)
	}

	logoutReq := requestWithToken(secondToken)
	if err := manager.Logout(ctx, logoutReq); err != nil {
		t.Fatalf("logout: %v", err)
	}
	status, err = manager.Status(ctx, requestWithToken(secondToken))
	if err != nil {
		t.Fatalf("status after logout: %v", err)
	}
	if status.Authenticated {
		t.Fatal("session still valid after logout")
	}

	var events int
	if err := manager.store.pool.QueryRow(ctx,
		`SELECT count(*) FROM shared.audit_events WHERE action = 'login_success'`).Scan(&events); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if events == 0 {
		t.Fatal("login_success audit missing")
	}
	report, err := audit.Verify(ctx, manager.store.pool)
	if err != nil {
		t.Fatalf("verify audit chain: %v", err)
	}
	if report.Events == 0 {
		t.Fatal("audit chain is empty")
	}
}

func TestManagerLoginLockout(t *testing.T) {
	manager := newTestManager(t, Options{MaxAttempts: 3, Lockout: time.Minute})
	ctx := context.Background()
	meta := RequestMeta{RemoteAddr: "127.0.0.1:50001", UserAgent: "integration-test"}

	const password = "Skryx-Strong-Pass-2026"
	if _, err := manager.Setup(ctx, "admin", password, meta); err != nil {
		t.Fatalf("setup: %v", err)
	}

	for i := 0; i < 3; i++ {
		if _, err := manager.Login(ctx, "admin", "wrong-password-value", meta); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d err = %v", i+1, err)
		}
	}

	_, err := manager.Login(ctx, "admin", password, meta)
	var locked *LockedError
	if !errors.As(err, &locked) {
		t.Fatalf("expected LockedError, got %v", err)
	}
	if locked.RetryAfter <= 0 {
		t.Fatalf("retry after = %v", locked.RetryAfter)
	}
}
