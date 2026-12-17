package store_test

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"

	"skryx/scanner/models"
)

// TestReplayRunPersistence 验证重放记录、头部 JSON 与证据 owner_type 扩展。
func TestReplayRunPersistence(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now()

	asset := &models.Asset{
		ID: uuid.NewString(), Kind: "domain", Value: "example.com", Normalized: "example.com",
		Environment: "lab", Tags: []string{"lab"}, CreatedAt: now,
	}
	if err := st.CreateAsset(ctx, asset); err != nil {
		t.Fatalf("create asset: %v", err)
	}
	authz := &models.Authorization{
		ID: uuid.NewString(), AssetID: asset.ID, Scope: map[string]interface{}{"paths": []string{"/app"}},
		AllowedCIDRs: []string{"93.184.216.0/24"},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		ApprovedBy: "admin", DocumentRef: "lab-replay", Status: "active", CreatedAt: now,
	}
	if err := st.CreateAuthorization(ctx, authz); err != nil {
		t.Fatalf("create authorization: %v", err)
	}

	run := &models.ReplayRun{
		ID:      uuid.NewString(),
		AuthzID: authz.ID,
		Method:  "GET",
		URL:     "https://example.com/app?q=1",
		RequestHeaders: map[string]string{
			"Accept": "text/html", "Authorization": "***",
		},
		StatusCode: 200,
		ResponseHeaders: map[string]string{
			"Content-Type": "text/html", "Set-Cookie": "***",
		},
		DurationMs: 42,
		CreatedAt:  now,
	}
	if err := st.CreateReplayRun(ctx, run); err != nil {
		t.Fatalf("create replay run: %v", err)
	}

	loaded, err := st.GetReplayRun(ctx, run.ID)
	if err != nil {
		t.Fatalf("get replay run: %v", err)
	}
	if loaded.AuthzID != authz.ID || loaded.Method != "GET" || loaded.StatusCode != 200 || loaded.DurationMs != 42 {
		t.Fatalf("loaded = %#v", loaded)
	}
	if loaded.RequestHeaders["Authorization"] != "***" || loaded.RequestHeaders["Accept"] != "text/html" {
		t.Fatalf("request headers = %#v", loaded.RequestHeaders)
	}
	if loaded.ResponseHeaders["Set-Cookie"] != "***" || loaded.ResponseHeaders["Content-Type"] != "text/html" {
		t.Fatalf("response headers = %#v", loaded.ResponseHeaders)
	}

	items, total, err := st.ListReplayRuns(ctx, authz.ID, 10, 0)
	if err != nil || total != 1 || len(items) != 1 || items[0].ID != run.ID {
		t.Fatalf("list total=%d len=%d err=%v", total, len(items), err)
	}
	if items, total, err = st.ListReplayRuns(ctx, uuid.NewString(), 10, 0); err != nil || total != 0 || len(items) != 0 {
		t.Fatalf("filtered total=%d len=%d err=%v", total, len(items), err)
	}

	// 迁移 000007 把 replay 加入证据 owner_type 白名单。
	sum := sha256.Sum256([]byte("replay evidence"))
	if _, err := st.CreateEvidenceBlob(ctx, &models.EvidenceBlob{
		SHA256: sum[:], SHA256Hex: "", MediaType: "text/plain", SizeBytes: 15,
		StoragePath: "test/replay-evidence.txt", CreatedAt: now,
	}); err != nil {
		t.Fatalf("create evidence blob: %v", err)
	}
	if err := st.CreateEvidenceRef(ctx, &models.EvidenceRef{
		ID: uuid.NewString(), BlobSHA: sum[:], OwnerType: "replay", OwnerID: run.ID,
		CreatedAt: now, MediaType: "text/plain", SizeBytes: 15,
	}); err != nil {
		t.Fatalf("create replay evidence ref: %v", err)
	}
}
