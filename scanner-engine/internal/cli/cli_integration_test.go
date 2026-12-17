package cli

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestMigrateAndAuditVerify 验证 CLI 的迁移入口与审计校验入口可独立执行。
// 未配置 SKX_TEST_PG_DSN 时跳过，避免触碰真实业务库。
func TestMigrateAndAuditVerify(t *testing.T) {
	adminDSN := os.Getenv("SKX_TEST_PG_DSN")
	if adminDSN == "" {
		adminDSN = os.Getenv("SKX_TEST_PG_ADMIN_DSN")
	}
	if adminDSN == "" {
		t.Skip("SKX_TEST_PG_DSN not set; skipping CLI integration test")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatalf("connect admin database: %v", err)
	}
	dbName := fmt.Sprintf("skryx_cli_test_%d", time.Now().UnixNano())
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
	host, port, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		host = parsed.Host
		port = strconv.Itoa(int(parsed.Port))
	}
	t.Setenv("PG_HOST", host)
	t.Setenv("PG_PORT", port)
	t.Setenv("PG_USER", parsed.User)
	password := parsed.Password
	if password == "" {
		// CI 临时集群使用 trust 认证，这里给一个占位口令以满足配置校验。
		password = "skryx-ci-test"
	}
	t.Setenv("PG_PASSWORD", password)
	t.Setenv("PG_DB", dbName)
	t.Setenv("PG_SSLMODE", "disable")
	t.Setenv("BIND_HOST", "127.0.0.1")
	t.Setenv("SCANNER_PROXY_BIND_HOST", "127.0.0.1")

	if code := Run([]string{"skryx", "migrate"}); code != 0 {
		t.Fatalf("migrate exit code = %d", code)
	}
	if code := Run([]string{"skryx", "audit", "verify"}); code != 0 {
		t.Fatalf("audit verify exit code = %d", code)
	}
	// 二次迁移必须幂等。
	if code := Run([]string{"skryx", "migrate"}); code != 0 {
		t.Fatalf("second migrate exit code = %d", code)
	}
}
