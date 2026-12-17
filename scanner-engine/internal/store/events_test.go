package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"skryx/scanner/internal/store"
)

// TestChangeNotificationRules 验证 RULE 会在写入后发出表级 NOTIFY，SSE 事件源可用。
func TestChangeNotificationRules(t *testing.T) {
	dsn := newTestDSN(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	if err := store.Migrate(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	listener, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect listener: %v", err)
	}
	defer func() { _ = listener.Close(context.Background()) }()
	if _, err := listener.Exec(ctx, "LISTEN skryx_scan_tasks"); err != nil {
		t.Fatalf("listen: %v", err)
	}

	taskID := uuid.NewString()
	if _, err := st.Pool().Exec(ctx,
		`INSERT INTO scanner.scan_tasks (id, name, target, target_type, status)
		 VALUES ($1, 'notify-test', 'http://example.test', 'web', 'pending')`, taskID); err != nil {
		t.Fatalf("insert task: %v", err)
	}

	waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
	defer waitCancel()
	notification, err := listener.WaitForNotification(waitCtx)
	if err != nil {
		t.Fatalf("wait notification: %v", err)
	}
	if notification.Channel != "skryx_scan_tasks" {
		t.Fatalf("channel = %s", notification.Channel)
	}
}
