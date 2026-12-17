package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"skryx/scanner/internal/store"
)

// newAuditTestDSN 创建隔离测试库；未配置管理连接串时跳过。
func newAuditTestDSN(t *testing.T) string {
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
	dbName := fmt.Sprintf("skryx_audit_test_%d", time.Now().UnixNano())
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
	return target.String()
}

func TestAppendVerifyAndTamperDetection(t *testing.T) {
	dsn := newAuditTestDSN(t)
	ctx := context.Background()
	if err := store.Migrate(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	defer pool.Close()

	writer := New(pool)
	for i := 0; i < 3; i++ {
		if err := writer.Append(ctx, Event{
			Actor:        "admin",
			Action:       "unit_test",
			ResourceType: "test",
			ResourceID:   fmt.Sprintf("res-%d", i),
			ClientIP:     "127.0.0.1",
			Detail:       json.RawMessage(`{"step":1}`),
			OccurredAt:   time.Now(),
		}); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}

	report, err := Verify(ctx, pool)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if report.Events != 3 {
		t.Fatalf("events = %d, want 3", report.Events)
	}

	if _, err := pool.Exec(ctx,
		`UPDATE shared.audit_events SET payload = payload || ' ' WHERE seq = (SELECT min(seq) FROM shared.audit_events)`); err != nil {
		t.Fatalf("tamper payload: %v", err)
	}
	if _, err := Verify(ctx, pool); err == nil {
		t.Fatal("verify should fail after payload tamper")
	}
}
