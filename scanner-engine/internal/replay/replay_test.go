package replay

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"skryx/scanner/models"
)

type fakeRepo struct {
	created []*models.ReplayRun
	item    *models.ReplayRun
	limit   int
	offset  int
}

func (f *fakeRepo) CreateReplayRun(_ context.Context, run *models.ReplayRun) error {
	f.created = append(f.created, run)
	return nil
}

func (f *fakeRepo) GetReplayRun(_ context.Context, id string) (*models.ReplayRun, error) {
	if f.item != nil {
		return f.item, nil
	}
	return &models.ReplayRun{ID: id}, nil
}

func (f *fakeRepo) ListReplayRuns(_ context.Context, _ string, limit, offset int) ([]*models.ReplayRun, int, error) {
	f.limit = limit
	f.offset = offset
	return []*models.ReplayRun{{ID: uuid.NewString()}}, 1, nil
}

type fakeScope struct {
	err   error
	calls int
}

func (f *fakeScope) Check(_ context.Context, _, _ string) error {
	f.calls++
	return f.err
}

type fakeClients struct {
	client *http.Client
	err    error
	used   int
}

func (f *fakeClients) NewClient(_ context.Context, _, _ string) (*http.Client, func(), error) {
	f.used++
	if f.err != nil {
		return nil, nil, f.err
	}
	return f.client, func() {}, nil
}

type fakeEvidence struct {
	calls     int
	body      []byte
	mediaType string
	ownerType string
	ownerID   string
	err       error
}

func (f *fakeEvidence) Put(_ context.Context, content []byte, mediaType, ownerType, ownerID string, _ bool) (*models.EvidenceRef, error) {
	f.calls++
	f.body = content
	f.mediaType = mediaType
	f.ownerType = ownerType
	f.ownerID = ownerID
	if f.err != nil {
		return nil, f.err
	}
	return &models.EvidenceRef{ID: "ev-1"}, nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func newService(repo *fakeRepo, scope *fakeScope, clients *fakeClients, evidence *fakeEvidence) *Service {
	service := New(repo, scope, clients, evidence)
	service.now = func() time.Time { return time.Unix(1700000000, 0) }
	return service
}

// TestRunMasksSensitiveHeaders 验证凭据头实际发送但落库脱敏，并写入证据。
func TestRunMasksSensitiveHeaders(t *testing.T) {
	var receivedAuth, receivedCookie, receivedHost, receivedAccept string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		receivedCookie = r.Header.Get("Cookie")
		receivedAccept = r.Header.Get("Accept")
		receivedHost = r.Host
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Set-Cookie", "session=secret")
		w.Header().Set("X-Trace", "abc")
		_, _ = io.WriteString(w, "hello replay")
	}))
	defer server.Close()

	repo := &fakeRepo{}
	scope := &fakeScope{}
	clients := &fakeClients{client: server.Client()}
	evidence := &fakeEvidence{}
	service := newService(repo, scope, clients, evidence)

	run, err := service.Run(context.Background(), Input{
		AuthzID: uuid.NewString(),
		Method:  "get",
		URL:     server.URL + "/a#frag",
		Headers: map[string]string{
			"Authorization": "Bearer top-secret",
			"Cookie":        "sid=abc",
			"Accept":        "text/plain",
			"Host":          "evil.test",
			"Connection":    "keep-alive",
		},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if receivedAuth != "Bearer top-secret" || receivedCookie != "sid=abc" || receivedAccept != "text/plain" {
		t.Fatalf("request headers not forwarded: auth=%q cookie=%q accept=%q", receivedAuth, receivedCookie, receivedAccept)
	}
	if receivedHost != strings.TrimPrefix(server.URL, "http://") {
		t.Fatalf("host override must be ignored, got %q", receivedHost)
	}
	if run.Method != http.MethodGet || run.URL != server.URL+"/a" {
		t.Fatalf("run target = %s %s", run.Method, run.URL)
	}
	if run.StatusCode != http.StatusOK || run.Error != "" {
		t.Fatalf("run = %#v", run)
	}
	if run.RequestHeaders["Authorization"] != "***" || run.RequestHeaders["Cookie"] != "***" {
		t.Fatalf("request headers not masked: %#v", run.RequestHeaders)
	}
	if _, ok := run.RequestHeaders["Host"]; ok {
		t.Fatalf("host header must not be stored: %#v", run.RequestHeaders)
	}
	if _, ok := run.RequestHeaders["Connection"]; ok {
		t.Fatalf("hop-by-hop header must not be stored: %#v", run.RequestHeaders)
	}
	if run.RequestHeaders["Accept"] != "text/plain" {
		t.Fatalf("accept header lost: %#v", run.RequestHeaders)
	}
	if run.ResponseHeaders["Set-Cookie"] != "***" || run.ResponseHeaders["X-Trace"] != "abc" {
		t.Fatalf("response headers not masked: %#v", run.ResponseHeaders)
	}
	if len(repo.created) != 1 || repo.created[0].ID != run.ID {
		t.Fatalf("record not persisted: %#v", repo.created)
	}
	if evidence.calls != 1 || string(evidence.body) != "hello replay" || evidence.mediaType != "text/plain" ||
		evidence.ownerType != "replay" || evidence.ownerID != run.ID {
		t.Fatalf("evidence = %#v", evidence)
	}
	if run.EvidenceRef != "ev-1" {
		t.Fatalf("evidence ref = %q", run.EvidenceRef)
	}
	if scope.calls != 1 {
		t.Fatalf("scope checks = %d", scope.calls)
	}
}

// TestRunRejectsUnsafeMethod 验证非安全方法在发起任何网络请求前被拒绝。
func TestRunRejectsUnsafeMethod(t *testing.T) {
	for _, method := range []string{"POST", "PUT", "DELETE", "PATCH", "TRACE"} {
		repo := &fakeRepo{}
		scope := &fakeScope{}
		clients := &fakeClients{client: http.DefaultClient}
		evidence := &fakeEvidence{}
		service := newService(repo, scope, clients, evidence)

		_, err := service.Run(context.Background(), Input{
			AuthzID: uuid.NewString(), Method: method, URL: "http://example.test/",
		})
		if !errors.Is(err, ErrMethodNotAllowed) {
			t.Fatalf("%s err = %v", method, err)
		}
		if scope.calls != 0 || clients.used != 0 || len(repo.created) != 0 || evidence.calls != 0 {
			t.Fatalf("%s must be rejected before side effects", method)
		}
	}
}

// TestRunRejectsTargetOutsideScope 验证授权拒绝时不发起请求、不落库。
func TestRunRejectsTargetOutsideScope(t *testing.T) {
	repo := &fakeRepo{}
	scope := &fakeScope{err: errors.New("目标路径在排除范围内")}
	clients := &fakeClients{client: http.DefaultClient}
	service := newService(repo, scope, clients, &fakeEvidence{})

	_, err := service.Run(context.Background(), Input{
		AuthzID: uuid.NewString(), Method: "GET", URL: "http://example.test/admin",
	})
	if !errors.Is(err, ErrTargetDenied) {
		t.Fatalf("err = %v", err)
	}
	if clients.used != 0 || len(repo.created) != 0 {
		t.Fatalf("denied replay must not execute")
	}
}

// TestRunTruncatesResponseBody 验证响应正文按 256KB 截断后进入证据。
func TestRunTruncatesResponseBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.WriteString(w, strings.Repeat("a", MaxResponseBytes+4096))
	}))
	defer server.Close()

	evidence := &fakeEvidence{}
	service := newService(&fakeRepo{}, &fakeScope{}, &fakeClients{client: server.Client()}, evidence)
	run, err := service.Run(context.Background(), Input{
		AuthzID: uuid.NewString(), Method: "GET", URL: server.URL,
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if run.StatusCode != http.StatusOK || run.Error != "" {
		t.Fatalf("run = %#v", run)
	}
	if len(evidence.body) != MaxResponseBytes {
		t.Fatalf("evidence body = %d, want %d", len(evidence.body), MaxResponseBytes)
	}
	if evidence.mediaType != "application/octet-stream" {
		t.Fatalf("media type = %s", evidence.mediaType)
	}
}

// TestRunRecordsNetworkFailure 验证网络失败也保留历史，并附带错误原因。
func TestRunRecordsNetworkFailure(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("dial tcp: connection refused")
	})}
	repo := &fakeRepo{}
	evidence := &fakeEvidence{}
	service := newService(repo, &fakeScope{}, &fakeClients{client: client}, evidence)

	run, err := service.Run(context.Background(), Input{
		AuthzID: uuid.NewString(), Method: "GET", URL: "http://example.test/health",
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if run.StatusCode != 0 || !strings.Contains(run.Error, "connection refused") {
		t.Fatalf("run = %#v", run)
	}
	if len(repo.created) != 1 || evidence.calls != 0 {
		t.Fatalf("failure must be persisted without evidence: %#v", repo.created)
	}
}

// TestRunRecordsEvidenceFailure 验证证据写入失败不丢失重放结果。
func TestRunRecordsEvidenceFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<html>ok</html>")
	}))
	defer server.Close()

	repo := &fakeRepo{}
	evidence := &fakeEvidence{err: errors.New("磁盘已满")}
	service := newService(repo, &fakeScope{}, &fakeClients{client: server.Client()}, evidence)

	run, err := service.Run(context.Background(), Input{
		AuthzID: uuid.NewString(), Method: "GET", URL: server.URL,
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if run.StatusCode != http.StatusOK || run.EvidenceRef != "" || !strings.Contains(run.Error, "写入重放证据失败") {
		t.Fatalf("run = %#v", run)
	}
	if len(repo.created) != 1 {
		t.Fatalf("record must still be persisted")
	}
}

func TestRunRejectsInvalidInput(t *testing.T) {
	service := newService(&fakeRepo{}, &fakeScope{}, &fakeClients{client: http.DefaultClient}, &fakeEvidence{})
	cases := []Input{
		{AuthzID: "not-a-uuid", Method: "GET", URL: "http://example.test/"},
		{AuthzID: uuid.NewString(), Method: "GET", URL: ""},
		{AuthzID: uuid.NewString(), Method: "GET", URL: "ftp://example.test/file"},
		{AuthzID: uuid.NewString(), Method: "GET", URL: "http://example.test/", Headers: map[string]string{"Bad Header": "x"}},
	}
	for index, input := range cases {
		if _, err := service.Run(context.Background(), input); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("case %d err = %v", index, err)
		}
	}
}

func TestListNormalizesPaging(t *testing.T) {
	repo := &fakeRepo{}
	service := newService(repo, &fakeScope{}, &fakeClients{}, &fakeEvidence{})

	items, total, page, pageSize, err := service.List(context.Background(), "", 0, 500)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(items) != 1 || total != 1 || page != 1 || pageSize != 100 {
		t.Fatalf("items=%d total=%d page=%d pageSize=%d", len(items), total, page, pageSize)
	}
	if repo.limit != 100 || repo.offset != 0 {
		t.Fatalf("repo limit=%d offset=%d", repo.limit, repo.offset)
	}

	if _, _, _, _, err := service.List(context.Background(), "bad-id", 1, 20); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("invalid authz err = %v", err)
	}
	if _, err := service.Get(context.Background(), "bad-id"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("invalid get err = %v", err)
	}
}

// TestRunHeadHasNoEvidence 验证 HEAD 不产生空证据。
func TestRunHeadHasNoEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	repo := &fakeRepo{}
	evidence := &fakeEvidence{}
	service := newService(repo, &fakeScope{}, &fakeClients{client: server.Client()}, evidence)
	run, err := service.Run(context.Background(), Input{
		AuthzID: uuid.NewString(), Method: "HEAD", URL: server.URL,
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if run.StatusCode != http.StatusNoContent || run.EvidenceRef != "" || evidence.calls != 0 {
		t.Fatalf("run = %#v, evidence calls = %d", run, evidence.calls)
	}
	if len(repo.created) != 1 {
		t.Fatalf("record not persisted")
	}
}
