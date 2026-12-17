package shield

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"skryx/scanner/models"
)

// writeTestCert 生成自签名证书并写入 {域名}.crt / {域名}.key 约定路径。
func writeTestCert(t testing.TB, dir, hostname string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: hostname},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{hostname},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(dir, hostname+".crt"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, hostname+".key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func newTLSRoute(hostname, mode string) *models.ShieldRoute {
	return &models.ShieldRoute{
		SiteID: uuid.NewString(), SiteName: "site-" + hostname, Hostname: hostname,
		UpstreamURL: "http://127.0.0.1:9", TLSMode: mode, Mode: "observe",
		RequestBodyLimit: 1 << 20,
	}
}

func newTLSProxy(t *testing.T, routes ...*models.ShieldRoute) *Proxy {
	t.Helper()
	proxy := NewProxy(nil, zap.NewNop())
	proxy.SetRoutes(routes)
	return proxy
}

// TestTLSEngineStrictSNI 验证只有已验证且启用的域名能拿到证书。
func TestTLSEngineStrictSNI(t *testing.T) {
	dir := t.TempDir()
	writeTestCert(t, dir, "app.test")
	proxy := newTLSProxy(t,
		newTLSRoute("app.test", "static"),
		newTLSRoute("acme.test", "acme"),
		newTLSRoute("plain.test", "off"),
	)
	metrics := NewMetrics()
	engine := NewTLSEngine(dir, nil, proxy, metrics, zap.NewNop())
	if count := engine.Refresh(); count != 1 {
		t.Fatalf("static certs = %d", count)
	}

	cert, err := engine.GetCertificate(&tls.ClientHelloInfo{ServerName: "app.test"})
	if err != nil {
		t.Fatalf("app.test: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "app.test" {
		t.Fatalf("cert dns names = %#v", leaf.DNSNames)
	}

	for name, hello := range map[string]*tls.ClientHelloInfo{
		"未知域名":      {ServerName: "unknown.test"},
		"缺少 SNI":    {ServerName: ""},
		"ACME 未启用":  {ServerName: "acme.test"},
		"站点未启用 TLS": {ServerName: "plain.test"},
	} {
		if _, err := engine.GetCertificate(hello); err == nil {
			t.Fatalf("%s 必须拒绝握手", name)
		}
	}
}

// TestTLSHTTPHandlerRedirects 验证 HTTP 301 跳转、off 站点放行与 ACME 路径例外。
func TestTLSHTTPHandlerRedirects(t *testing.T) {
	dir := t.TempDir()
	writeTestCert(t, dir, "app.test")
	proxy := newTLSProxy(t, newTLSRoute("app.test", "static"), newTLSRoute("plain.test", "off"))
	engine := NewTLSEngine(dir, nil, proxy, NewMetrics(), zap.NewNop())
	engine.Refresh()

	reached := ""
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = r.Host
		w.WriteHeader(http.StatusNoContent)
	})
	handler := engine.HTTPHandler(next, 8443)

	redirect := httptest.NewRecorder()
	handler.ServeHTTP(redirect, httptest.NewRequest(http.MethodGet, "http://app.test/a/b?q=1", nil))
	if redirect.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d", redirect.Code)
	}
	if location := redirect.Header().Get("Location"); location != "https://app.test:8443/a/b?q=1" {
		t.Fatalf("location = %q", location)
	}

	plain := httptest.NewRecorder()
	handler.ServeHTTP(plain, httptest.NewRequest(http.MethodGet, "http://plain.test/", nil))
	if plain.Code != http.StatusNoContent || reached != "plain.test" {
		t.Fatalf("off 站点必须继续明文代理: status=%d reached=%q", plain.Code, reached)
	}

	unknown := httptest.NewRecorder()
	handler.ServeHTTP(unknown, httptest.NewRequest(http.MethodGet, "http://other.test/", nil))
	if unknown.Code != http.StatusNoContent || reached != "other.test" {
		t.Fatalf("未接入域名必须交给代理返回 421: status=%d", unknown.Code)
	}

	challenge := httptest.NewRecorder()
	handler.ServeHTTP(challenge, httptest.NewRequest(http.MethodGet,
		"http://app.test/.well-known/acme-challenge/token", nil))
	if challenge.Code != http.StatusNotFound {
		t.Fatalf("未启用 ACME 时挑战路径应 404: status=%d", challenge.Code)
	}
}

// TestTLSEndToEndHandshake 验证真实 TLS 握手、证书选择与代理转发，未知 SNI 握手失败。
func TestTLSEndToEndHandshake(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("secure"))
	}))
	defer upstream.Close()

	dir := t.TempDir()
	writeTestCert(t, dir, "secure.test")
	route := newTLSRoute("secure.test", "static")
	route.UpstreamURL = upstream.URL
	proxy := newTLSProxy(t, route)
	engine := NewTLSEngine(dir, nil, proxy, NewMetrics(), zap.NewNop())
	engine.Refresh()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: proxy, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(tls.NewListener(listener, engine.TLSConfig())) }()
	defer func() { _ = server.Close() }()

	certPEM, err := os.ReadFile(filepath.Join(dir, "secure.test.crt"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("无法加载测试证书")
	}

	client, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
		ServerName: "secure.test", RootCAs: pool, MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("TLS 握手失败: %v", err)
	}
	defer client.Close()
	if version := client.ConnectionState().Version; version < tls.VersionTLS12 {
		t.Fatalf("TLS 版本过低: %x", version)
	}
	if _, err := fmt.Fprintf(client, "GET / HTTP/1.1\r\nHost: secure.test\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}

	if connection, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
		ServerName: "unknown.test", InsecureSkipVerify: true,
	}); err == nil {
		_ = connection.Close()
		t.Fatal("未知 SNI 必须握手失败")
	}
	if connection, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
	}); err == nil {
		_ = connection.Close()
		t.Fatal("缺少 SNI 必须握手失败")
	}
}

// TestACMEHostPolicy 验证只有 tls_mode=acme 的已验证域名可以触发签发。
func TestACMEHostPolicy(t *testing.T) {
	proxy := newTLSProxy(t,
		newTLSRoute("acme.test", "acme"),
		newTLSRoute("static.test", "static"),
		newTLSRoute("plain.test", "off"),
	)
	policy := NewACMEHostPolicy(proxy)
	if err := policy(context.Background(), "ACME.TEST."); err != nil {
		t.Fatalf("acme.test 应被允许: %v", err)
	}
	for _, host := range []string{"static.test", "plain.test", "unknown.test", ""} {
		if err := policy(context.Background(), host); err == nil {
			t.Fatalf("%q 必须被 HostPolicy 拒绝", host)
		}
	}
}

// TestACMEProviderSetup 验证邮箱校验、缓存目录创建与 HTTP-01 交给 autocert。
func TestACMEProviderSetup(t *testing.T) {
	if _, err := NewACMEProvider(t.TempDir(), "", "", nil); err == nil {
		t.Fatal("缺少邮箱时必须拒绝创建 ACME")
	}
	cacheDir := filepath.Join(t.TempDir(), "acme")
	provider, err := NewACMEProvider(cacheDir, "ops@example.com", "", func(context.Context, string) error {
		return nil
	})
	if err != nil {
		t.Fatalf("创建 ACME: %v", err)
	}
	if info, err := os.Stat(cacheDir); err != nil || !info.IsDir() {
		t.Fatalf("缓存目录未创建: %v", err)
	}

	fallbackHit := false
	handler := provider.HTTPHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fallbackHit = true
		w.WriteHeader(http.StatusNoContent)
	}))
	challenge := httptest.NewRecorder()
	handler.ServeHTTP(challenge, httptest.NewRequest(http.MethodGet,
		"http://acme.test/.well-known/acme-challenge/missing", nil))
	if challenge.Code != http.StatusNotFound || fallbackHit {
		t.Fatalf("缺失 token 的挑战应 404 且不进入 fallback: status=%d fallback=%t",
			challenge.Code, fallbackHit)
	}
	normal := httptest.NewRecorder()
	handler.ServeHTTP(normal, httptest.NewRequest(http.MethodGet, "http://acme.test/", nil))
	if normal.Code != http.StatusNoContent || !fallbackHit {
		t.Fatalf("普通请求必须交给 fallback: status=%d", normal.Code)
	}
}
