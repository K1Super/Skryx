package shield

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"skryx/scanner/models"
)

type fakeRepo struct {
	policies  map[string]*models.ShieldPolicy
	sites     map[string]*models.ShieldSite
	hostnames map[string]*models.ShieldHostname
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{
		policies:  map[string]*models.ShieldPolicy{},
		sites:     map[string]*models.ShieldSite{},
		hostnames: map[string]*models.ShieldHostname{},
	}
}

func (f *fakeRepo) EnsureDefaultShieldPolicy(_ context.Context, id string) (*models.ShieldPolicy, error) {
	if policy, ok := f.policies["default"]; ok {
		return policy, nil
	}
	policy := &models.ShieldPolicy{
		ID: id, Name: "default", ParanoiaLevel: 1, InboundThreshold: 5, OutboundThreshold: 4,
		RequestBodyLimit: 1 << 20, ResponseBodyLimit: 1 << 20, Version: 1, RuleExclusions: []string{},
	}
	f.policies["default"] = policy
	return policy, nil
}

func (f *fakeRepo) GetDefaultShieldPolicy(ctx context.Context) (*models.ShieldPolicy, error) {
	return f.EnsureDefaultShieldPolicy(ctx, "default-policy")
}

func (f *fakeRepo) GetShieldPolicy(_ context.Context, id string) (*models.ShieldPolicy, error) {
	for _, policy := range f.policies {
		if policy.ID == id {
			return policy, nil
		}
	}
	return nil, errors.New("policy not found")
}

func (f *fakeRepo) ListShieldPolicies(context.Context) ([]*models.ShieldPolicy, error) {
	items := make([]*models.ShieldPolicy, 0, len(f.policies))
	for _, policy := range f.policies {
		items = append(items, policy)
	}
	return items, nil
}

func (f *fakeRepo) CreateShieldPolicy(_ context.Context, policy *models.ShieldPolicy) error {
	f.policies[policy.Name] = policy
	return nil
}

func (f *fakeRepo) CreateShieldSite(_ context.Context, site *models.ShieldSite) error {
	copied := *site
	copied.Hostnames = nil
	for _, hostname := range site.Hostnames {
		record := hostname
		f.hostnames[record.Hostname] = &record
		copied.Hostnames = append(copied.Hostnames, record)
	}
	f.sites[site.ID] = &copied
	return nil
}

func (f *fakeRepo) GetShieldSite(_ context.Context, id string) (*models.ShieldSite, error) {
	site, ok := f.sites[id]
	if !ok {
		return nil, ErrSiteNotFound
	}
	items, _ := f.ListShieldHostnames(context.Background(), id)
	copied := *site
	copied.Hostnames = items
	return &copied, nil
}

func (f *fakeRepo) ListShieldSites(_ context.Context, limit, offset int) ([]*models.ShieldSite, int, error) {
	items := make([]*models.ShieldSite, 0, len(f.sites))
	for _, site := range f.sites {
		items = append(items, site)
	}
	return items, len(items), nil
}

func (f *fakeRepo) UpdateShieldSite(_ context.Context, site *models.ShieldSite) error {
	copied := *site
	for hostname, record := range f.hostnames {
		if record.SiteID == site.ID {
			keep := false
			for _, item := range site.Hostnames {
				if item.Hostname == hostname {
					keep = true
					break
				}
			}
			if !keep {
				delete(f.hostnames, hostname)
			}
		}
	}
	copied.Hostnames = nil
	for _, hostname := range site.Hostnames {
		record := hostname
		f.hostnames[record.Hostname] = &record
		copied.Hostnames = append(copied.Hostnames, record)
	}
	copied.Version++
	f.sites[site.ID] = &copied
	return nil
}

func (f *fakeRepo) DeleteShieldSite(_ context.Context, id string) error {
	delete(f.sites, id)
	for hostname, record := range f.hostnames {
		if record.SiteID == id {
			delete(f.hostnames, hostname)
		}
	}
	return nil
}

func (f *fakeRepo) ListShieldHostnames(_ context.Context, siteID string) ([]models.ShieldHostname, error) {
	items := make([]models.ShieldHostname, 0)
	for _, record := range f.hostnames {
		if record.SiteID == siteID {
			items = append(items, *record)
		}
	}
	return items, nil
}

func (f *fakeRepo) GetShieldHostname(_ context.Context, hostname string) (*models.ShieldHostname, error) {
	record, ok := f.hostnames[hostname]
	if !ok {
		return nil, errors.New("hostname not found")
	}
	copied := *record
	return &copied, nil
}

func (f *fakeRepo) ShieldHostnamesInUse(_ context.Context, hostnames []string, excludeSiteID string) ([]string, error) {
	taken := make([]string, 0)
	for _, hostname := range hostnames {
		if record, ok := f.hostnames[hostname]; ok && record.SiteID != excludeSiteID {
			taken = append(taken, hostname)
		}
	}
	return taken, nil
}

func (f *fakeRepo) MarkShieldHostnameChecked(_ context.Context, hostname string, verified bool, errMsg string) (*models.ShieldHostname, error) {
	record, ok := f.hostnames[hostname]
	if !ok {
		return nil, errors.New("hostname not found")
	}
	record.LastCheckedAt = time.Now()
	record.LastError = errMsg
	if verified {
		record.VerifiedAt = time.Now()
	}
	copied := *record
	return &copied, nil
}

type fakeResolver struct {
	records map[string][]string
}

func (f fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return f.records[name], nil
}

func TestNormalizeHostnameAndUpstream(t *testing.T) {
	valid := map[string]string{
		"Example.COM.": "example.com",
		"127.0.0.1":    "127.0.0.1",
		"localhost":    "localhost",
	}
	for input, expected := range valid {
		actual, err := NormalizeHostname(input)
		if err != nil || actual != expected {
			t.Fatalf("NormalizeHostname(%q) = %q, %v", input, actual, err)
		}
	}
	for _, input := range []string{"", "*.example.com", "example.com:8080", "bad host", "-bad.example.com"} {
		if _, err := NormalizeHostname(input); err == nil {
			t.Fatalf("NormalizeHostname(%q) must fail", input)
		}
	}

	if upstream, err := NormalizeUpstream("http://127.0.0.1:9000/app/"); err != nil || upstream != "http://127.0.0.1:9000/app/" {
		t.Fatalf("upstream = %q, %v", upstream, err)
	}
	for _, input := range []string{"ftp://example.com", "http://user:pass@example.com", "http://example.com/?q=1", "http://example.com/#x", "http://example.com/../x"} {
		if _, err := NormalizeUpstream(input); err == nil {
			t.Fatalf("NormalizeUpstream(%q) must fail", input)
		}
	}
}

func TestCreateSiteDefaultsAndTokens(t *testing.T) {
	repo := newFakeRepo()
	service := New(repo)
	site, err := service.CreateSite(context.Background(), SiteInput{
		Name:        "blog",
		UpstreamURL: "http://127.0.0.1:9000/app",
		Hostnames:   &[]string{"App.Test", "app.test"},
	})
	if err != nil {
		t.Fatalf("create site: %v", err)
	}
	if site.Mode != "observe" || site.FailMode != "open" || !site.Enabled || site.TLSMode != "off" {
		t.Fatalf("site defaults = %#v", site)
	}
	if len(site.Hostnames) != 1 || site.Hostnames[0].Hostname != "app.test" || site.Hostnames[0].VerificationToken == "" {
		t.Fatalf("hostnames = %#v", site.Hostnames)
	}
	if _, err := service.CreateSite(context.Background(), SiteInput{
		Name: "dup", UpstreamURL: "http://127.0.0.1:9001", Hostnames: &[]string{"app.test"},
	}); !errors.Is(err, ErrHostnameInUse) {
		t.Fatalf("duplicate hostname err = %v", err)
	}
}

func TestCreateSiteBlockRequiresVerification(t *testing.T) {
	repo := newFakeRepo()
	service := New(repo)
	if _, err := service.CreateSite(context.Background(), SiteInput{
		Name: "blocked", UpstreamURL: "http://127.0.0.1:9000",
		Hostnames: &[]string{"block.test"}, Mode: "block",
	}); !errors.Is(err, ErrBlockRequiresConfirm) {
		t.Fatalf("without confirm err = %v", err)
	}
	if _, err := service.CreateSite(context.Background(), SiteInput{
		Name: "blocked", UpstreamURL: "http://127.0.0.1:9000",
		Hostnames: &[]string{"block.test"}, Mode: "block", ConfirmBlock: true,
	}); !errors.Is(err, ErrBlockNotReady) {
		t.Fatalf("unverified block err = %v", err)
	}
}

func TestUpdateSiteBlockAfterVerification(t *testing.T) {
	repo := newFakeRepo()
	service := New(repo)
	site, err := service.CreateSite(context.Background(), SiteInput{
		Name: "blog", UpstreamURL: "http://127.0.0.1:9000", Hostnames: &[]string{"app.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	record := repo.hostnames["app.test"]
	record.VerifiedAt = time.Now()

	if _, err := service.UpdateSite(context.Background(), site.ID, SiteInput{Mode: "block"}); !errors.Is(err, ErrBlockRequiresConfirm) {
		t.Fatalf("block without confirm err = %v", err)
	}
	updated, err := service.UpdateSite(context.Background(), site.ID, SiteInput{Mode: "block", ConfirmBlock: true})
	if err != nil || updated.Mode != "block" {
		t.Fatalf("block update = %#v, %v", updated, err)
	}
}

func TestVerifyHostnameByDNS(t *testing.T) {
	repo := newFakeRepo()
	service := New(repo)
	site, err := service.CreateSite(context.Background(), SiteInput{
		Name: "blog", UpstreamURL: "http://127.0.0.1:9000", Hostnames: &[]string{"dns.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	token := repo.hostnames["dns.test"].VerificationToken
	service.resolver = fakeResolver{records: map[string][]string{
		"_skryx-verification.dns.test": {"other", token},
	}}
	record, err := service.VerifyHostname(context.Background(), site.ID, "dns.test", "dns")
	if err != nil || !record.Verified() {
		t.Fatalf("verify = %#v, %v", record, err)
	}

	service.resolver = fakeResolver{records: map[string][]string{"_skryx-verification.dns.test": {"wrong"}}}
	repo.hostnames["dns.test"].VerifiedAt = time.Time{}
	if _, err := service.VerifyHostname(context.Background(), site.ID, "dns.test", "dns"); !errors.Is(err, ErrVerification) {
		t.Fatalf("mismatch err = %v", err)
	}
	if repo.hostnames["dns.test"].LastError == "" {
		t.Fatal("verification error not recorded")
	}
}

func TestVerifyHostnameByFile(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/skryx-verification.txt" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, "token-value\n")
	}))
	defer server.Close()

	repo := newFakeRepo()
	service := New(repo)
	site, err := service.CreateSite(context.Background(), SiteInput{
		Name: "blog", UpstreamURL: "http://127.0.0.1:9000", Hostnames: &[]string{"file.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	repo.hostnames["file.test"].VerificationToken = "token-value"
	serverHost := strings.TrimPrefix(server.URL, "http://")
	service.client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		request.URL.Scheme = "http"
		request.URL.Host = serverHost
		return http.DefaultTransport.RoundTrip(request)
	})}
	record, err := service.VerifyHostname(context.Background(), site.ID, "file.test", "file")
	if err != nil || !record.Verified() {
		t.Fatalf("file verify = %#v, %v", record, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }
