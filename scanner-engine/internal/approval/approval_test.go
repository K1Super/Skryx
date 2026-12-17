package approval

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"skryx/scanner/models"
)

type fakeRepository struct {
	mu      sync.Mutex
	items   map[string]*models.Approval
	byNonce map[string]string
}

func newFakeRepository() *fakeRepository {
	return &fakeRepository{items: map[string]*models.Approval{}, byNonce: map[string]string{}}
}

func (f *fakeRepository) CreateApproval(_ context.Context, approval *models.Approval) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	copied := *approval
	f.items[approval.ID] = &copied
	f.byNonce[approval.Nonce] = approval.ID
	return nil
}

func (f *fakeRepository) GetApproval(_ context.Context, id string) (*models.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	item, ok := f.items[id]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	copied := *item
	return &copied, nil
}

func (f *fakeRepository) ApproveApproval(_ context.Context, id, approvedBy string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	item, ok := f.items[id]
	if !ok || item.Status != "pending" || !time.Now().Before(item.ExpiresAt) {
		return 0, nil
	}
	item.Status = "approved"
	item.ApprovedBy = approvedBy
	item.ApprovedAt = time.Now()
	return 1, nil
}

func (f *fakeRepository) ConsumeApproval(_ context.Context, nonce string, scopeHash []byte) (*models.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.byNonce[nonce]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	item := f.items[id]
	if item.Status != "approved" || !item.UsedAt.IsZero() || !time.Now().Before(item.ExpiresAt) ||
		!bytes.Equal(item.ScopeHash, scopeHash) {
		return nil, pgx.ErrNoRows
	}
	item.Status = "consumed"
	item.UsedAt = time.Now()
	copied := *item
	return &copied, nil
}

func (f *fakeRepository) RevokeApproval(_ context.Context, id string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	item, ok := f.items[id]
	if !ok || (item.Status != "pending" && item.Status != "approved") || !item.UsedAt.IsZero() {
		return 0, nil
	}
	item.Status = "revoked"
	return 1, nil
}

func (f *fakeRepository) ListApprovals(_ context.Context, status string, limit, offset int) ([]*models.Approval, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*models.Approval, 0)
	for _, item := range f.items {
		if status == "" || item.Status == status {
			copied := *item
			out = append(out, &copied)
		}
	}
	return out, len(out), nil
}

func testRequest() Request {
	return Request{
		SubjectType: "finding",
		SubjectID:   "11111111-1111-1111-1111-111111111111",
		Action:      "exploit",
		Capability:  "S2",
		Module:      "sqlmap.read",
		Params:      map[string]interface{}{"url": "https://example.test/item?id=1", "rows": 5},
		Limits:      map[string]interface{}{"max_rows": 5, "max_requests": 10},
	}
}

func TestCreateValidatesInput(t *testing.T) {
	service := New(newFakeRepository())
	ctx := context.Background()

	cases := []struct {
		name   string
		mutate func(*Request)
	}{
		{"subject type", func(r *Request) { r.SubjectType = "report" }},
		{"subject id", func(r *Request) { r.SubjectID = "not-uuid" }},
		{"action", func(r *Request) { r.Action = "delete" }},
		{"capability", func(r *Request) { r.Capability = "S9" }},
		{"module", func(r *Request) { r.Module = "bad module!" }},
		{"unknown limit", func(r *Request) { r.Limits["shell"] = true }},
		{"row limit", func(r *Request) { r.Limits["max_rows"] = 100000 }},
		{"path traversal", func(r *Request) { r.Limits["allowed_paths"] = []interface{}{"/etc/../secret"} }},
		{"command metachar", func(r *Request) { r.Limits["allowed_commands"] = []interface{}{"cat /etc/passwd; rm -rf /"} }},
	}
	for _, item := range cases {
		request := testRequest()
		item.mutate(&request)
		if _, err := service.Create(ctx, request); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: err = %v, want ErrInvalid", item.name, err)
		}
	}
}

func TestCreateClampsTTL(t *testing.T) {
	service := New(newFakeRepository())
	request := testRequest()
	request.TTL = 2 * time.Hour
	approval, err := service.Create(context.Background(), request)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if got := approval.ExpiresAt.Sub(approval.CreatedAt); got != maxTTL {
		t.Fatalf("ttl = %v, want %v", got, maxTTL)
	}
	if approval.Status != "pending" || len(approval.Nonce) < 32 {
		t.Fatalf("approval = %#v", approval)
	}
}

func TestApproveAndConsumeOnce(t *testing.T) {
	repo := newFakeRepository()
	service := New(repo)
	ctx := context.Background()
	request := testRequest()

	approval, err := service.Create(ctx, request)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := service.Consume(ctx, approval.Nonce, request); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("consume before approve err = %v", err)
	}
	if _, err := service.Approve(ctx, approval.ID, "admin"); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if _, err := service.Approve(ctx, approval.ID, "admin"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("second approve err = %v", err)
	}

	wrongScope := request
	wrongScope.Params = map[string]interface{}{"url": "https://example.test/other"}
	if _, err := service.Consume(ctx, approval.Nonce, wrongScope); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("wrong scope err = %v", err)
	}

	consumed, err := service.Consume(ctx, approval.Nonce, request)
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	if consumed.Status != "consumed" {
		t.Fatalf("status = %s", consumed.Status)
	}
	if _, err := service.Consume(ctx, approval.Nonce, request); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("replay err = %v", err)
	}
}

func TestRevokeAndExpiry(t *testing.T) {
	repo := newFakeRepository()
	service := New(repo)
	ctx := context.Background()

	pending, err := service.Create(ctx, testRequest())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := service.Revoke(ctx, pending.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if err := service.Revoke(ctx, pending.ID); !errors.Is(err, ErrNotPending) {
		t.Fatalf("second revoke err = %v", err)
	}

	short := testRequest()
	short.TTL = time.Millisecond
	expiring, err := service.Create(ctx, short)
	if err != nil {
		t.Fatalf("create short: %v", err)
	}
	time.Sleep(3 * time.Millisecond)
	if _, err := service.Approve(ctx, expiring.ID, "admin"); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("expired approve err = %v", err)
	}
}

func TestScopeHashStableAndParamSensitive(t *testing.T) {
	left := testRequest()
	right := testRequest()
	leftHash, err := ScopeHash(left)
	if err != nil {
		t.Fatalf("hash left: %v", err)
	}
	rightHash, err := ScopeHash(right)
	if err != nil {
		t.Fatalf("hash right: %v", err)
	}
	if !bytes.Equal(leftHash, rightHash) {
		t.Fatal("same request must produce identical scope hash")
	}

	changed := testRequest()
	changed.Params["rows"] = 6
	changedHash, err := ScopeHash(changed)
	if err != nil {
		t.Fatalf("hash changed: %v", err)
	}
	if bytes.Equal(leftHash, changedHash) {
		t.Fatal("parameter change must alter scope hash")
	}
}
