package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"skryx/scanner/internal/store"
)

// TestArchiveWritesAnchorAndChecksum 验证归档导出、校验文件、锚点写入与幂等。
func TestArchiveWritesAnchorAndChecksum(t *testing.T) {
	dsn := newAuditTestDSN(t)
	ctx := context.Background()
	if err := store.Migrate(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()

	writer := New(pool)
	for index := 0; index < 3; index++ {
		if err := writer.Append(ctx, Event{
			Actor: "admin", Action: "test.archive", ResourceType: "test",
			ResourceID: fmt.Sprintf("r-%d", index), Detail: json.RawMessage(`{"index":1}`),
		}); err != nil {
			t.Fatalf("append: %v", err)
		}
	}

	report, err := Archive(ctx, pool, time.Now().Add(time.Minute), t.TempDir())
	if err != nil {
		t.Fatalf("archive: %v", err)
	}
	if report.Events != 3 || report.FromSeq == 0 || report.AnchorSeq != report.ToSeq {
		t.Fatalf("report = %#v", report)
	}

	data, err := os.ReadFile(report.File)
	if err != nil {
		t.Fatalf("read archive: %v", err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != report.SHA256 {
		t.Fatalf("checksum mismatch: %s", report.SHA256)
	}
	checksum, err := os.ReadFile(report.File + ".sha256")
	if err != nil || !strings.Contains(string(checksum), report.SHA256) {
		t.Fatalf("checksum file = %q, err = %v", checksum, err)
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 {
		t.Fatalf("lines = %d", len(lines))
	}
	var first ArchiveEvent
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("decode event: %v", err)
	}
	if first.Payload == "" || first.PrevHash == "" || first.Hash == "" || first.Action != "test.archive" {
		t.Fatalf("event = %#v", first)
	}

	var anchorHash []byte
	if err := pool.QueryRow(ctx,
		`SELECT hash FROM shared.audit_anchors WHERE seq = $1`, report.AnchorSeq).Scan(&anchorHash); err != nil {
		t.Fatalf("anchor: %v", err)
	}
	if hex.EncodeToString(anchorHash) != first.Hash && len(anchorHash) != sha256.Size {
		t.Fatalf("anchor hash length = %d", len(anchorHash))
	}
	if _, err := Verify(ctx, pool); err != nil {
		t.Fatalf("verify after archive: %v", err)
	}

	second, err := Archive(ctx, pool, time.Now().Add(time.Minute), t.TempDir())
	if err != nil || second.Events != 3 || second.AnchorSeq != report.AnchorSeq {
		t.Fatalf("second archive = %#v, err = %v", second, err)
	}
}
