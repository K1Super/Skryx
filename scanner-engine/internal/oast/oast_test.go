package oast

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/miekg/dns"

	"skryx/scanner/models"
)

type fakeRepository struct {
	mu       sync.Mutex
	tokens   map[string]*models.OASTToken
	items    []*models.OASTInteraction
	byFinger map[[32]byte]struct{}
}

func newFakeRepository() *fakeRepository {
	return &fakeRepository{
		tokens:   map[string]*models.OASTToken{},
		byFinger: map[[32]byte]struct{}{},
	}
}

func (f *fakeRepository) CreateOASTToken(_ context.Context, token *models.OASTToken) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	copied := *token
	f.tokens[token.Token] = &copied
	return nil
}

func (f *fakeRepository) GetOASTToken(_ context.Context, token string) (*models.OASTToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	item, ok := f.tokens[token]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	copied := *item
	return &copied, nil
}

func (f *fakeRepository) RevokeOASTToken(_ context.Context, token string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	item, ok := f.tokens[token]
	if !ok || item.Status != "active" {
		return 0, nil
	}
	item.Status = "revoked"
	return 1, nil
}

func (f *fakeRepository) InsertOASTInteraction(_ context.Context, item *models.OASTInteraction) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var key [32]byte
	copy(key[:], item.Fingerprint)
	if _, ok := f.byFinger[key]; ok {
		return false, nil
	}
	f.byFinger[key] = struct{}{}
	copied := *item
	if copied.ReceivedAt.IsZero() {
		copied.ReceivedAt = copied.OccurredAt
	}
	f.items = append(f.items, &copied)
	return true, nil
}

func (f *fakeRepository) ListOASTInteractions(_ context.Context, token, findingID string, limit int, before time.Time, beforeID string) ([]*models.OASTInteraction, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*models.OASTInteraction, 0)
	for _, item := range f.items {
		if token != "" && item.Token != token {
			continue
		}
		if findingID != "" && item.FindingID != findingID {
			continue
		}
		copied := *item
		out = append(out, &copied)
	}
	return out, nil
}

func (f *fakeRepository) FirstOASTInteractionAfter(_ context.Context, token string, since time.Time) (*models.OASTInteraction, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, item := range f.items {
		if item.Token == token && !item.ReceivedAt.Before(since) {
			copied := *item
			return &copied, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func newTestService(t *testing.T) (*Service, *fakeRepository) {
	t.Helper()
	repo := newFakeRepository()
	service, err := New(repo, Config{Domain: "oast.test", AnswerIP: "127.0.0.9", TTL: time.Hour})
	if err != nil {
		t.Fatalf("new oast service: %v", err)
	}
	return service, repo
}

func TestIssueAndTokenParsing(t *testing.T) {
	service, repo := newTestService(t)
	ctx := context.Background()
	token, err := service.Issue(ctx, "11111111-1111-1111-1111-111111111111", "")
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if len(token.Token) != 24 || token.Host != token.Token+".oast.test" {
		t.Fatalf("token = %#v", token)
	}
	if _, ok := repo.tokens[token.Token]; !ok {
		t.Fatal("token not persisted")
	}
	if got, ok := service.tokenFromHost(token.Host); !ok || got != token.Token {
		t.Fatalf("tokenFromHost = %q %v", got, ok)
	}
	if _, ok := service.tokenFromHost("multi.label.oast.test"); ok {
		t.Fatal("multi-label host must be rejected")
	}
	if _, ok := service.tokenFromHost("other.test"); ok {
		t.Fatal("foreign zone must be rejected")
	}
}

func TestHandleDNSRecordsInteraction(t *testing.T) {
	service, repo := newTestService(t)
	ctx := context.Background()
	token, err := service.Issue(ctx, "22222222-2222-2222-2222-222222222222", "")
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	collector := NewDNSCollector(service, "127.0.0.1:0", nil)
	writer := &fakeDNSWriter{remote: &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 40000}}
	request := new(dns.Msg)
	request.SetQuestion(dns.Fqdn(token.Host), dns.TypeA)
	collector.handle(writer, request)

	if writer.msg == nil || writer.msg.Rcode != dns.RcodeSuccess {
		t.Fatalf("dns reply = %#v", writer.msg)
	}
	if len(writer.msg.Answer) != 1 {
		t.Fatalf("answers = %d", len(writer.msg.Answer))
	}
	record, ok := writer.msg.Answer[0].(*dns.A)
	if !ok || record.A.String() != "127.0.0.9" {
		t.Fatalf("answer = %#v", writer.msg.Answer[0])
	}
	if len(repo.items) != 1 || repo.items[0].Protocol != "dns" || repo.items[0].RemoteAddr != "203.0.113.7" {
		t.Fatalf("interactions = %#v", repo.items)
	}
	if repo.items[0].FindingID != "22222222-2222-2222-2222-222222222222" {
		t.Fatalf("finding id = %s", repo.items[0].FindingID)
	}

	// 重复查询不应产生第二条记录。
	collector.handle(writer, request)
	if len(repo.items) != 1 {
		t.Fatalf("duplicate interaction stored: %d", len(repo.items))
	}
}

func TestHandleDNSRefusesForeignZone(t *testing.T) {
	service, repo := newTestService(t)
	collector := NewDNSCollector(service, "127.0.0.1:0", nil)
	writer := &fakeDNSWriter{remote: &net.UDPAddr{IP: net.ParseIP("203.0.113.8"), Port: 40000}}
	request := new(dns.Msg)
	request.SetQuestion("evil.example.", dns.TypeA)
	collector.handle(writer, request)
	if writer.msg == nil || writer.msg.Rcode != dns.RcodeRefused {
		t.Fatalf("rcode = %#v", writer.msg)
	}
	if len(repo.items) != 0 {
		t.Fatalf("foreign zone persisted: %d", len(repo.items))
	}
}

func TestHandleHTTPRecordsMinimalFields(t *testing.T) {
	service, repo := newTestService(t)
	ctx := context.Background()
	token, err := service.Issue(ctx, "33333333-3333-3333-3333-333333333333", "")
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	request := httptest.NewRequest("POST", "http://"+token.Host+"/probe?x=1", strings.NewReader("secret-body"))
	request.Host = token.Host
	request.RemoteAddr = "203.0.113.9:50000"
	request.Header.Set("User-Agent", "skryx-test")

	item, ok := service.HandleHTTP(ctx, request)
	if !ok || item == nil {
		t.Fatal("expected interaction")
	}
	if item.Protocol != "http" || item.Method != "POST" || item.Path != "/probe?x=1" {
		t.Fatalf("item = %#v", item)
	}
	if len(repo.items) != 1 {
		t.Fatalf("interactions = %d", len(repo.items))
	}
	if _, leaked := item.Detail["body"]; leaked {
		t.Fatal("request body must not be stored")
	}
	if item.Detail["body_bytes"].(int) != len("secret-body") {
		t.Fatalf("body_bytes = %v", item.Detail["body_bytes"])
	}
}

func TestRevokedAndExpiredTokensRejected(t *testing.T) {
	service, repo := newTestService(t)
	ctx := context.Background()
	issued, err := service.Issue(ctx, "44444444-4444-4444-4444-444444444444", "")
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if err := service.Revoke(ctx, issued.Token); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, ok := service.HandleDNS(ctx, issued.Host, "A", "203.0.113.10"); ok {
		t.Fatal("revoked token must be rejected")
	}

	expired, err := service.Issue(ctx, "55555555-5555-5555-5555-555555555555", "")
	if err != nil {
		t.Fatalf("issue expired: %v", err)
	}
	repo.tokens[expired.Token].ExpiresAt = time.Now().Add(-time.Minute)
	expiredRequest := httptest.NewRequest("GET", "http://"+expired.Host+"/", nil)
	expiredRequest.Host = expired.Host
	if _, ok := service.HandleHTTP(ctx, expiredRequest); ok {
		t.Fatal("expired token must be rejected")
	}

	if _, ok := service.HandleDNS(ctx, "unknown.oast.test", "A", "203.0.113.11"); ok {
		t.Fatal("unknown token must be rejected")
	}
}

func TestWaitReturnsInteraction(t *testing.T) {
	service, repo := newTestService(t)
	ctx := context.Background()
	token, err := service.Issue(ctx, "66666666-6666-6666-6666-666666666666", "")
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	since := time.Now().Add(-time.Second)
	if _, ok := service.HandleDNS(ctx, token.Host, "A", "203.0.113.12"); !ok {
		t.Fatal("expected interaction persisted")
	}
	item, found, err := service.Wait(ctx, token.Token, since, 200*time.Millisecond)
	if err != nil || !found || item == nil {
		t.Fatalf("wait = %#v %v %v", item, found, err)
	}
	if len(repo.items) != 1 {
		t.Fatalf("items = %d", len(repo.items))
	}

	timeoutCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if _, found, err := service.Wait(timeoutCtx, token.Token, time.Now().Add(time.Hour), time.Second); err == nil || found {
		t.Fatalf("wait should stop on context: found=%v err=%v", found, err)
	}
}

func TestIssueRejectsInvalidConfig(t *testing.T) {
	if _, err := New(newFakeRepository(), Config{Domain: "nodot"}); err == nil {
		t.Fatal("invalid domain must be rejected")
	}
	if _, err := New(newFakeRepository(), Config{Domain: "oast.test", AnswerIP: "not-an-ip"}); err == nil {
		t.Fatal("invalid answer ip must be rejected")
	}
}

func newHTTPRequest(host string) *httptest.ResponseRecorder {
	return nil
}

type fakeDNSWriter struct {
	msg    *dns.Msg
	remote net.Addr
}

func (f *fakeDNSWriter) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5353}
}
func (f *fakeDNSWriter) RemoteAddr() net.Addr { return f.remote }
func (f *fakeDNSWriter) WriteMsg(msg *dns.Msg) error {
	f.msg = msg
	return nil
}
func (f *fakeDNSWriter) Write([]byte) (int, error) { return 0, errors.New("not implemented") }
func (f *fakeDNSWriter) Close() error              { return nil }
func (f *fakeDNSWriter) TsigStatus() error         { return nil }
func (f *fakeDNSWriter) TsigTimersOnly(bool)       {}
func (f *fakeDNSWriter) Hijack()                   {}
