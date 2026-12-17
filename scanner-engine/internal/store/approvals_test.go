package store_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"skryx/scanner/internal/approval"
	"skryx/scanner/models"
)

// TestApprovalScopeBinding 验证审批在数据库中保留范围哈希，消费只对匹配范围生效一次。
func TestApprovalScopeBinding(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	request := approval.Request{
		SubjectType: "finding",
		SubjectID:   uuid.NewString(),
		Action:      "exploit",
		Capability:  "S2",
		Module:      "sqlmap",
		Params:      map[string]interface{}{"action": "dbs"},
	}
	scopeHash, err := approval.ScopeHash(request)
	if err != nil {
		t.Fatalf("scope hash: %v", err)
	}
	record := &models.Approval{
		ID:          uuid.NewString(),
		SubjectType: "finding",
		SubjectID:   request.SubjectID,
		Action:      "exploit",
		ScopeHash:   scopeHash,
		Limits:      map[string]interface{}{"max_rows": float64(5)},
		ExpiresAt:   time.Now().Add(5 * time.Minute),
		Nonce:       "nonce-" + uuid.NewString(),
		Status:      "pending",
	}
	if err := st.CreateApproval(ctx, record); err != nil {
		t.Fatalf("create approval: %v", err)
	}

	loaded, err := st.GetApproval(ctx, record.ID)
	if err != nil {
		t.Fatalf("get approval: %v", err)
	}
	if !bytes.Equal(loaded.ScopeHash, scopeHash) {
		t.Fatalf("scope hash mismatch: %x != %x", loaded.ScopeHash, scopeHash)
	}
	if loaded.Nonce != record.Nonce {
		t.Fatalf("nonce mismatch")
	}

	if affected, err := st.ApproveApproval(ctx, record.ID, "admin"); err != nil || affected != 1 {
		t.Fatalf("approve = %d, %v", affected, err)
	}

	wrong := sha256.Sum256([]byte("wrong-scope"))
	if _, err := st.ConsumeApproval(ctx, record.Nonce, wrong[:]); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("wrong scope consume err = %v, want ErrNoRows", err)
	}

	consumed, err := st.ConsumeApproval(ctx, record.Nonce, scopeHash)
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	if consumed.Status != "consumed" {
		t.Fatalf("status = %s", consumed.Status)
	}
	if _, err := st.ConsumeApproval(ctx, record.Nonce, scopeHash); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("replay err = %v, want ErrNoRows", err)
	}
}
