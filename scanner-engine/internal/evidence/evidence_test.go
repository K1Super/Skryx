package evidence

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"skryx/scanner/models"
)

type fakeRepository struct {
	mu    sync.Mutex
	blobs map[string]*models.EvidenceBlob
	refs  map[string]*models.EvidenceRef
}

func newFakeRepository() *fakeRepository {
	return &fakeRepository{
		blobs: map[string]*models.EvidenceBlob{},
		refs:  map[string]*models.EvidenceRef{},
	}
}

func (f *fakeRepository) CreateEvidenceBlob(_ context.Context, blob *models.EvidenceBlob) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.blobs[string(blob.SHA256)]; ok {
		return false, nil
	}
	copied := *blob
	f.blobs[string(blob.SHA256)] = &copied
	return true, nil
}

func (f *fakeRepository) GetEvidenceBlob(_ context.Context, sha []byte) (*models.EvidenceBlob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	blob, ok := f.blobs[string(sha)]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	copied := *blob
	return &copied, nil
}

func (f *fakeRepository) CreateEvidenceRef(_ context.Context, ref *models.EvidenceRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	copied := *ref
	f.refs[ref.ID] = &copied
	return nil
}

func (f *fakeRepository) GetEvidenceRef(_ context.Context, id string) (*models.EvidenceRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ref, ok := f.refs[id]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	copied := *ref
	return &copied, nil
}

func (f *fakeRepository) ListEvidenceRefsByOwner(_ context.Context, ownerType, ownerID string) ([]*models.EvidenceRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*models.EvidenceRef, 0)
	for _, ref := range f.refs {
		if ref.OwnerType == ownerType && ref.OwnerID == ownerID {
			copied := *ref
			out = append(out, &copied)
		}
	}
	return out, nil
}

func (f *fakeRepository) DeleteEvidenceRef(_ context.Context, id string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ref, ok := f.refs[id]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	delete(f.refs, id)
	return ref.BlobSHA, nil
}

func (f *fakeRepository) DeleteEvidenceBlobIfUnreferenced(_ context.Context, sha []byte) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ref := range f.refs {
		if string(ref.BlobSHA) == string(sha) {
			return "", pgx.ErrNoRows
		}
	}
	blob, ok := f.blobs[string(sha)]
	if !ok {
		return "", pgx.ErrNoRows
	}
	delete(f.blobs, string(sha))
	return blob.StoragePath, nil
}

func (f *fakeRepository) PinEvidenceRefsByOwner(_ context.Context, ownerType, ownerID string, pinned bool) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var count int64
	for _, ref := range f.refs {
		if ref.OwnerType == ownerType && ref.OwnerID == ownerID {
			ref.Pinned = pinned
			count++
		}
	}
	return count, nil
}

func newTestService(t *testing.T) (*Service, *fakeRepository) {
	t.Helper()
	repo := newFakeRepository()
	service, err := New(repo, Config{Root: t.TempDir(), MaxBytes: 1024})
	if err != nil {
		t.Fatalf("new evidence service: %v", err)
	}
	return service, repo
}

func TestPutDeduplicatesContent(t *testing.T) {
	service, repo := newTestService(t)
	ctx := context.Background()
	content := []byte(`{"probe":"same"}`)

	first, err := service.Put(ctx, content, "application/json", "verification", "11111111-1111-1111-1111-111111111111", false)
	if err != nil {
		t.Fatalf("put first: %v", err)
	}
	second, err := service.Put(ctx, content, "application/json", "finding", "22222222-2222-2222-2222-222222222222", false)
	if err != nil {
		t.Fatalf("put second: %v", err)
	}
	if first.BlobSHAHex != second.BlobSHAHex {
		t.Fatalf("digest mismatch: %s != %s", first.BlobSHAHex, second.BlobSHAHex)
	}
	if len(repo.blobs) != 1 {
		t.Fatalf("blobs = %d, want 1", len(repo.blobs))
	}
	if len(repo.refs) != 2 {
		t.Fatalf("refs = %d, want 2", len(repo.refs))
	}
}

func TestReadDetectsTamperedContent(t *testing.T) {
	service, repo := newTestService(t)
	ctx := context.Background()
	ref, err := service.Put(ctx, []byte("original"), "text/plain", "finding", "33333333-3333-3333-3333-333333333333", false)
	if err != nil {
		t.Fatalf("put: %v", err)
	}

	data, got, err := service.Read(ctx, ref.ID)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(data) != "original" || got.ID != ref.ID {
		t.Fatalf("read mismatch: %q %s", data, got.ID)
	}

	blob := repo.blobs[string(ref.BlobSHA)]
	if err := os.WriteFile(blob.StoragePath, []byte("tampered"), 0o600); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if _, _, err := service.Read(ctx, ref.ID); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("read tampered err = %v, want ErrIntegrity", err)
	}
}

func TestDeleteRespectsPinnedAndRefCount(t *testing.T) {
	service, repo := newTestService(t)
	ctx := context.Background()
	content := []byte("evidence")

	pinned, err := service.Put(ctx, []byte("pinned-evidence"), "text/plain", "report", "44444444-4444-4444-4444-444444444444", true)
	if err != nil {
		t.Fatalf("put pinned: %v", err)
	}
	if err := service.Delete(ctx, pinned.ID); !errors.Is(err, ErrPinned) {
		t.Fatalf("delete pinned err = %v, want ErrPinned", err)
	}
	if _, err := os.Stat(repo.blobs[string(pinned.BlobSHA)].StoragePath); err != nil {
		t.Fatalf("pinned blob file should remain: %v", err)
	}

	first, err := service.Put(ctx, content, "text/plain", "verification", "55555555-5555-5555-5555-555555555555", false)
	if err != nil {
		t.Fatalf("put first: %v", err)
	}
	second, err := service.Put(ctx, content, "text/plain", "finding", "66666666-6666-6666-6666-666666666666", false)
	if err != nil {
		t.Fatalf("put second: %v", err)
	}

	if err := service.Delete(ctx, first.ID); err != nil {
		t.Fatalf("delete first: %v", err)
	}
	if _, err := service.repo.GetEvidenceBlob(ctx, first.BlobSHA); err != nil {
		t.Fatalf("blob should remain referenced: %v", err)
	}
	blob := repo.blobs[string(first.BlobSHA)]
	if _, err := os.Stat(blob.StoragePath); err != nil {
		t.Fatalf("blob file should remain: %v", err)
	}

	if err := service.Delete(ctx, second.ID); err != nil {
		t.Fatalf("delete second: %v", err)
	}
	if _, err := service.repo.GetEvidenceBlob(ctx, first.BlobSHA); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("blob should be removed, err = %v", err)
	}
	if _, err := os.Stat(blob.StoragePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("blob file should be removed, err = %v", err)
	}
}

func TestPutRejectsUnsupportedInput(t *testing.T) {
	service, _ := newTestService(t)
	ctx := context.Background()

	if _, err := service.Put(ctx, []byte("x"), "application/x-msdownload", "finding", "77777777-7777-7777-7777-777777777777", false); !errors.Is(err, ErrUnsupportedMediaType) {
		t.Fatalf("unsupported media err = %v", err)
	}
	if _, err := service.Put(ctx, []byte("x"), "text/plain", "unknown", "77777777-7777-7777-7777-777777777777", false); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("owner type err = %v", err)
	}
	if _, err := service.Put(ctx, []byte("x"), "text/plain", "finding", "not-a-uuid", false); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("owner id err = %v", err)
	}
	oversized := make([]byte, 2048)
	if _, err := service.Put(ctx, oversized, "text/plain", "finding", "77777777-7777-7777-7777-777777777777", false); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversize err = %v", err)
	}
}
