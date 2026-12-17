package egress

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"testing"
	"time"

	"go.uber.org/zap"

	"skryx/scanner/internal/offense"
)

type staticResolver struct {
	scope *offense.Scope
}

func (s staticResolver) ResolveScope(context.Context, string) (*offense.Scope, error) {
	return s.scope, nil
}

func freeAddr(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()
	return addr
}

func TestProxyEnforcesScopeAndToken(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	targetURL, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(targetURL.Port())
	if err != nil {
		t.Fatal(err)
	}

	scope := &offense.Scope{
		AuthzID:         "11111111-1111-1111-1111-111111111111",
		AssetKind:       "ip",
		AssetNormalized: "127.0.0.1",
		AllowedCIDRs:    []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		Paths:           []string{"/ok"},
		Ports:           map[int]struct{}{port: {}},
	}

	addr := freeAddr(t)
	registry := NewRegistry(staticResolver{scope: scope}, addr, zap.NewNop())
	defer registry.Close()
	server := NewServer(registry, addr, zap.NewNop())
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	token, proxyURL, err := registry.Register(context.Background(), "task-1", scope.AuthzID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if token == "" || proxyURL == "" {
		t.Fatal("empty token or proxy url")
	}

	parsedProxy, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(parsedProxy)},
		Timeout:   5 * time.Second,
	}

	resp, err := client.Get(target.URL + "/ok")
	if err != nil {
		t.Fatalf("allowed request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("allowed status = %d", resp.StatusCode)
	}

	resp, err = client.Get(target.URL + "/bad")
	if err != nil {
		t.Fatalf("denied request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("denied status = %d, want 403", resp.StatusCode)
	}

	resp, err = client.Get("http://127.0.0.2/ok")
	if err != nil {
		t.Fatalf("out-of-scope request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("out-of-scope status = %d, want 403", resp.StatusCode)
	}

	noTokenURL, _ := url.Parse("http://" + addr)
	noTokenClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(noTokenURL)},
		Timeout:   5 * time.Second,
	}
	resp, err = noTokenClient.Get(target.URL + "/ok")
	if err != nil {
		t.Fatalf("missing token request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("missing token status = %d, want 407", resp.StatusCode)
	}
}
