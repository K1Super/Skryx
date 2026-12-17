package offense

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"skryx/scanner/models"
)

type fakeRepo struct {
	assets map[string]*models.Asset
	auths  map[string]*models.Authorization
}

func (f *fakeRepo) GetAuthorization(_ context.Context, id string) (*models.Authorization, error) {
	auth, ok := f.auths[id]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return auth, nil
}

func (f *fakeRepo) GetAsset(_ context.Context, id string) (*models.Asset, error) {
	asset, ok := f.assets[id]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return asset, nil
}

func (f *fakeRepo) CreateAsset(_ context.Context, asset *models.Asset) error {
	f.assets[asset.ID] = asset
	return nil
}

func (f *fakeRepo) ListAssets(_ context.Context, _, _ int) ([]*models.Asset, int, error) {
	return nil, 0, nil
}

func (f *fakeRepo) CreateAuthorization(_ context.Context, auth *models.Authorization) error {
	f.auths[auth.ID] = auth
	return nil
}

func (f *fakeRepo) ListAuthorizations(_ context.Context, _ string, _, _ int) ([]*models.Authorization, int, error) {
	return nil, 0, nil
}

func (f *fakeRepo) RevokeAuthorization(_ context.Context, _ string) (int64, error) {
	return 0, nil
}

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if addrs, ok := f[host]; ok {
		return addrs, nil
	}
	return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
}

func newTestService() (*Service, *fakeRepo, string) {
	asset := &models.Asset{
		ID: "asset-1", Kind: "domain", Value: "example.com", Normalized: "example.com", Environment: "lab",
	}
	auth := &models.Authorization{
		ID: "11111111-1111-1111-1111-111111111111", AssetID: asset.ID, Status: "active",
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		Scope: map[string]interface{}{"paths": []interface{}{"/app"}, "ports": []interface{}{float64(443)}},
	}
	repo := &fakeRepo{
		assets: map[string]*models.Asset{asset.ID: asset},
		auths:  map[string]*models.Authorization{auth.ID: auth},
	}
	service := New(repo)
	service.now = func() time.Time { return time.Now() }
	service.resolver = fakeResolver{
		"example.com":     {netip.MustParseAddr("93.184.216.34")},
		"private.example": {netip.MustParseAddr("127.0.0.1")},
		"sub.example.com": {netip.MustParseAddr("93.184.216.35")},
	}
	return service, repo, auth.ID
}

func TestCheckAllowsAuthorizedTarget(t *testing.T) {
	service, _, authID := newTestService()
	if err := service.Check(context.Background(), authID, "https://example.com/app/login"); err != nil {
		t.Fatalf("authorized target rejected: %v", err)
	}
	if err := service.Check(context.Background(), authID, "https://sub.example.com/app"); err != nil {
		t.Fatalf("authorized subdomain rejected: %v", err)
	}
}

func TestCheckRejectsPathPortAndAddress(t *testing.T) {
	service, _, authID := newTestService()
	if err := service.Check(context.Background(), authID, "https://example.com/admin"); err == nil {
		t.Fatal("path outside scope must be rejected")
	}
	if err := service.Check(context.Background(), authID, "https://example.com:8443/app"); err == nil {
		t.Fatal("port outside scope must be rejected")
	}
	if err := service.Check(context.Background(), authID, "https://private.example/app"); err == nil {
		t.Fatal("private address must be rejected")
	}
}

func TestCheckAllowsExplicitPrivateCIDR(t *testing.T) {
	service, repo, authID := newTestService()
	repo.auths[authID].AllowedCIDRs = []string{"127.0.0.1/32"}
	repo.assets["asset-private"] = &models.Asset{
		ID: "asset-private", Kind: "domain", Value: "private.example", Normalized: "private.example",
	}
	repo.auths[authID].AssetID = "asset-private"
	if err := service.Check(context.Background(), authID, "https://private.example/app"); err != nil {
		t.Fatalf("explicit private CIDR rejected: %v", err)
	}
}

func TestCheckRejectsExpiredAuthorization(t *testing.T) {
	service, repo, authID := newTestService()
	repo.auths[authID].NotAfter = time.Now().Add(-time.Minute)
	if err := service.Check(context.Background(), authID, "https://example.com/app"); err == nil {
		t.Fatal("expired authorization must be rejected")
	}
}
