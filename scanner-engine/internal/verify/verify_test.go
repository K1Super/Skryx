package verify

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"skryx/scanner/models"
)

type fakeRepository struct {
	mu            sync.Mutex
	finding       *models.Vulnerability
	verifications map[string]*models.Verification
	createErr     error
	closed        bool
}

func newFakeRepository(finding *models.Vulnerability) *fakeRepository {
	return &fakeRepository{finding: finding, verifications: map[string]*models.Verification{}}
}

func (f *fakeRepository) GetFinding(_ context.Context, id string) (*models.Vulnerability, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.finding == nil || f.finding.ID != id {
		return nil, errors.New("finding not found")
	}
	copied := *f.finding
	return &copied, nil
}

func (f *fakeRepository) CreateVerification(_ context.Context, verification *models.Verification) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		return f.createErr
	}
	copied := *verification
	f.verifications[verification.ID] = &copied
	return nil
}

func (f *fakeRepository) FinishVerification(_ context.Context, id, status string, result map[string]interface{}, errMsg, evidenceRef string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	item, ok := f.verifications[id]
	if !ok {
		return errors.New("verification not found")
	}
	item.Status = status
	item.Result = result
	item.Error = errMsg
	item.EvidenceRef = evidenceRef
	item.FinishedAt = time.Now()
	return nil
}

func (f *fakeRepository) GetVerification(_ context.Context, id string) (*models.Verification, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	item, ok := f.verifications[id]
	if !ok {
		return nil, errors.New("verification not found")
	}
	copied := *item
	return &copied, nil
}

func (f *fakeRepository) ListVerifications(_ context.Context, findingID string, limit int) ([]*models.Verification, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*models.Verification, 0)
	for _, item := range f.verifications {
		if item.FindingID == findingID {
			copied := *item
			out = append(out, &copied)
		}
	}
	return out, nil
}

func (f *fakeRepository) StartFindingVerification(_ context.Context, findingID string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, nil
	}
	f.finding.Status = "verifying"
	return 1, nil
}

func (f *fakeRepository) FinishFindingVerification(_ context.Context, findingID string, verified bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if verified {
		f.finding.Status = "verified"
		f.finding.VerificationState = "verified"
	} else {
		f.finding.VerificationState = "failed"
		if f.finding.Status == "verifying" {
			f.finding.Status = "new"
		}
	}
	return nil
}

type fakeEvidence struct {
	mu      sync.Mutex
	content []byte
	refs    []*models.EvidenceRef
}

func (f *fakeEvidence) Put(_ context.Context, content []byte, mediaType, ownerType, ownerID string, pinned bool) (*models.EvidenceRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ref := &models.EvidenceRef{ID: "ev-1", OwnerType: ownerType, OwnerID: ownerID, MediaType: mediaType, SizeBytes: int64(len(content))}
	f.content = content
	f.refs = append(f.refs, ref)
	return ref, nil
}

type passthroughFactory struct{}

func (passthroughFactory) NewClient(context.Context, string, string) (*http.Client, func(), error) {
	return &http.Client{Timeout: 5 * time.Second}, func() {}, nil
}

type fakeOAST struct {
	token       *models.OASTToken
	interaction *models.OASTInteraction
}

func (f *fakeOAST) Issue(_ context.Context, findingID, authzID string) (*models.OASTToken, error) {
	f.token = &models.OASTToken{Token: "0123456789abcdef01234567", Host: "0123456789abcdef01234567.oast.test", FindingID: findingID}
	return f.token, nil
}

func (f *fakeOAST) Wait(context.Context, string, time.Time, time.Duration) (*models.OASTInteraction, bool, error) {
	if f.interaction == nil {
		return nil, false, nil
	}
	return f.interaction, true, nil
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name    string
		finding *models.Vulnerability
		want    string
	}{
		{"cwe sqli", &models.Vulnerability{CWEID: "CWE-89"}, ClassSQLi},
		{"cwe xss", &models.Vulnerability{CWE: "cwe-79"}, ClassXSS},
		{"cwe ssrf", &models.Vulnerability{CWEID: "CWE-918"}, ClassSSRF},
		{"cwe rce", &models.Vulnerability{CWEID: "CWE-78"}, ClassRCE},
		{"type fallback", &models.Vulnerability{Type: "Reflected XSS"}, ClassXSS},
		{"unknown", &models.Vulnerability{Type: "开放端口"}, ""},
	}
	for _, item := range cases {
		if got := Classify(item.finding); got != item.want {
			t.Fatalf("%s: classify = %q, want %q", item.name, got, item.want)
		}
	}
}

func TestSQLiVerifier(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("item"), "'1'='2") {
			_, _ = w.Write([]byte("<html>no rows</html>"))
			return
		}
		_, _ = w.Write([]byte(strings.Repeat("row ", 120) + "<html>rows</html>"))
	}))
	defer server.Close()

	verifier := NewSQLiVerifier(passthroughFactory{})
	outcome, err := verifier.Verify(context.Background(), &Target{
		ID: "f1", TaskID: "t1", AuthzID: "a1",
		URL: server.URL + "/item", Method: "GET", Parameter: "item",
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if outcome.Status != "verified" {
		t.Fatalf("status = %s, summary = %s", outcome.Status, outcome.Summary)
	}
	if len(outcome.Evidence) == 0 {
		t.Fatal("evidence must not be empty")
	}

	stable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("same ", 200)))
	}))
	defer stable.Close()
	outcome, err = verifier.Verify(context.Background(), &Target{
		ID: "f2", TaskID: "t2", AuthzID: "a2",
		URL: stable.URL + "/item", Method: "GET", Parameter: "item",
	})
	if err != nil {
		t.Fatalf("verify stable: %v", err)
	}
	if outcome.Status != "failed" {
		t.Fatalf("stable status = %s, want failed", outcome.Status)
	}
}

func TestXSSVerifier(t *testing.T) {
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>" + r.URL.Query().Get("q") + "</html>"))
	}))
	defer echo.Close()

	outcome, err := NewXSSVerifier(passthroughFactory{}).Verify(context.Background(), &Target{
		ID: "f1", TaskID: "t1", AuthzID: "a1",
		URL: echo.URL + "/search", Method: "GET", Parameter: "q",
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if outcome.Status != "verified" {
		t.Fatalf("status = %s, summary = %s", outcome.Status, outcome.Summary)
	}

	encoded := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := strings.ReplaceAll(r.URL.Query().Get("q"), "<", "&lt;")
		_, _ = w.Write([]byte("<html>" + q + "</html>"))
	}))
	defer encoded.Close()
	outcome, err = NewXSSVerifier(passthroughFactory{}).Verify(context.Background(), &Target{
		ID: "f2", TaskID: "t2", AuthzID: "a2",
		URL: encoded.URL + "/search", Method: "GET", Parameter: "q",
	})
	if err != nil {
		t.Fatalf("verify encoded: %v", err)
	}
	if outcome.Status != "failed" {
		t.Fatalf("encoded status = %s, want failed", outcome.Status)
	}
}

func TestOASTVerifier(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	issuer := &fakeOAST{interaction: &models.OASTInteraction{
		Protocol: "dns", RemoteAddr: "203.0.113.5", QueryName: "0123456789abcdef01234567.oast.test", ReceivedAt: time.Now(),
	}}
	outcome, err := NewSSRFVerifier(passthroughFactory{}, issuer).Verify(context.Background(), &Target{
		ID: "f1", TaskID: "t1", AuthzID: "a1",
		URL: server.URL + "/fetch", Method: "GET", Parameter: "url",
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if outcome.Status != "verified" {
		t.Fatalf("status = %s, summary = %s", outcome.Status, outcome.Summary)
	}

	if _, err := NewRCEVerifier(passthroughFactory{}, nil).Verify(context.Background(), &Target{
		URL: server.URL, Parameter: "cmd",
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("nil issuer err = %v", err)
	}
}

func TestServiceVerifyPersistsEvidence(t *testing.T) {
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>" + r.URL.Query().Get("q") + "</html>"))
	}))
	defer echo.Close()

	finding := &models.Vulnerability{
		ID: "11111111-1111-1111-1111-111111111111", TaskID: "22222222-2222-2222-2222-222222222222",
		AuthzID: "33333333-3333-3333-3333-333333333333", CWEID: "CWE-79",
		URL: echo.URL + "/search", Method: "GET", Parameter: "q", Status: "new",
	}
	repo := newFakeRepository(finding)
	evidence := &fakeEvidence{}
	registry := NewRegistry(NewXSSVerifier(passthroughFactory{}))
	service := New(repo, registry, evidence)

	record, err := service.Verify(context.Background(), finding.ID)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if record.Status != "verified" || record.EvidenceRef != "ev-1" {
		t.Fatalf("record = %#v", record)
	}
	if finding.Status != "verified" || finding.VerificationState != "verified" {
		t.Fatalf("finding = %#v", finding)
	}
	if len(evidence.content) == 0 {
		t.Fatal("evidence content must be stored")
	}
}

func TestServiceRejectsUnsupportedAndConcurrent(t *testing.T) {
	finding := &models.Vulnerability{
		ID: "44444444-4444-4444-4444-444444444444", AuthzID: "55555555-5555-5555-5555-555555555555",
		CWEID: "CWE-22", URL: "https://example.test", Parameter: "file",
	}
	service := New(newFakeRepository(finding), NewRegistry(), nil)
	if _, err := service.Verify(context.Background(), finding.ID); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unsupported err = %v", err)
	}

	supported := &models.Vulnerability{
		ID: "66666666-6666-6666-6666-666666666666", AuthzID: "77777777-7777-7777-7777-777777777777",
		CWEID: "CWE-79", URL: "https://example.test", Method: "GET", Parameter: "q",
	}
	repo := newFakeRepository(supported)
	repo.createErr = &pgconn.PgError{Code: "23505"}
	service = New(repo, NewRegistry(NewXSSVerifier(passthroughFactory{})), nil)
	if _, err := service.Verify(context.Background(), supported.ID); !errors.Is(err, ErrInProgress) {
		t.Fatalf("in progress err = %v", err)
	}

	closedRepo := newFakeRepository(supported)
	closedRepo.closed = true
	service = New(closedRepo, NewRegistry(NewXSSVerifier(passthroughFactory{})), &fakeEvidence{})
	if _, err := service.Verify(context.Background(), supported.ID); !errors.Is(err, ErrFindingClosed) {
		t.Fatalf("closed err = %v", err)
	}
}
