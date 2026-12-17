package shield

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"go.uber.org/zap"
)

const (
	acmeChallengePath = "/.well-known/acme-challenge/"
	acmeALPNProto     = "acme-tls/1"
)

var (
	errUnknownSNI         = errors.New("未知 SNI 域名")
	errTLSDisabled        = errors.New("站点未启用 TLS")
	errCertificateMissing = errors.New("站点证书缺失或不可用")
	errACMEUnavailable    = errors.New("ACME 未启用")
)

// staticCert 是缓存的自签名/商用证书与源文件修改时间。
type staticCert struct {
	cert    *tls.Certificate
	modTime int64
}

// TLSEngine 负责严格 SNI 证书选择：只有已验证且启用的域名才可能握手成功。
// 静态证书按 {certDir}/{域名}.crt 与 {域名}.key 约定加载；ACME 证书按需签发。
type TLSEngine struct {
	certDir string
	acme    *ACMEProvider
	proxy   *Proxy
	metrics *Metrics
	log     *zap.Logger

	mu    sync.Mutex
	certs map[string]*staticCert
}

// NewTLSEngine 创建 TLS 引擎；acme 为 nil 表示未启用 ACME。
func NewTLSEngine(certDir string, acme *ACMEProvider, proxy *Proxy, metrics *Metrics, log *zap.Logger) *TLSEngine {
	return &TLSEngine{
		certDir: certDir, acme: acme, proxy: proxy, metrics: metrics, log: log,
		certs: map[string]*staticCert{},
	}
}

// Refresh 重新扫描证书目录，返回可用静态证书数量；单个证书损坏不影响其他域名。
// 目录不可读时保留既有缓存，避免瞬时 IO 故障导致全线握手失败。
func (e *TLSEngine) Refresh() int {
	entries, err := os.ReadDir(e.certDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			e.log.Warn("读取静态证书目录失败", zap.String("dir", e.certDir), zap.Error(err))
		}
		return e.StaticCount()
	}
	loaded := map[string]*staticCert{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".crt") {
			continue
		}
		hostname, err := NormalizeHostname(strings.TrimSuffix(entry.Name(), ".crt"))
		if err != nil {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		e.mu.Lock()
		cached := e.certs[hostname]
		e.mu.Unlock()
		if cached != nil && cached.modTime == info.ModTime().UnixNano() {
			loaded[hostname] = cached
			continue
		}
		item, err := e.loadStatic(hostname)
		if err != nil {
			e.log.Warn("加载静态证书失败", zap.String("hostname", hostname), zap.Error(err))
			continue
		}
		loaded[hostname] = item
	}
	e.mu.Lock()
	e.certs = loaded
	count := len(loaded)
	e.mu.Unlock()
	return count
}

// StaticCount 返回当前缓存的静态证书数量。
func (e *TLSEngine) StaticCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.certs)
}

// Active 表示数据面已具备 TLS 能力：存在静态证书或已启用 ACME。
// 公网绑定要求 Active 为真，否则拒绝启动，不降级为明文。
func (e *TLSEngine) Active() bool {
	return e.acme != nil || e.StaticCount() > 0
}

// ACMEEnabled 表示是否启用 ACME 自动签发。
func (e *TLSEngine) ACMEEnabled() bool { return e.acme != nil }

// TLSConfig 返回数据面 TLS 配置：最低 1.2、禁用压缩、按 SNI 选择证书。
// Go 默认套件已剔除 RC4/3DES 等弱算法，TLS 1.3 套件不可配置，因此不额外收窄。
func (e *TLSEngine) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"h2", "http/1.1", acmeALPNProto},
		GetCertificate: e.GetCertificate,
	}
}

// GetCertificate 是严格 SNI 入口：未验证域名、未知域名与未启用 TLS 的站点一律拒绝握手。
func (e *TLSEngine) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	hostname, err := NormalizeHostname(hello.ServerName)
	if err != nil {
		e.observe("no_sni")
		return nil, fmt.Errorf("%w: 缺少或非法 SNI", errUnknownSNI)
	}
	mode, ok := e.proxy.TLSMode(hostname)
	if !ok {
		e.observe("unknown_sni")
		return nil, fmt.Errorf("%w: %s", errUnknownSNI, hostname)
	}
	if isACMEALPN(hello) {
		if e.acme == nil || mode != "acme" {
			e.observe("acme_error")
			return nil, fmt.Errorf("%w: %s", errACMEUnavailable, hostname)
		}
		cert, err := e.acme.GetCertificate(hello)
		if err != nil {
			e.observe("acme_error")
			return nil, err
		}
		e.observe("ok")
		return cert, nil
	}
	switch mode {
	case "static":
		cert, err := e.staticCertificate(hostname)
		if err != nil {
			e.observe("missing_cert")
			return nil, err
		}
		e.observe("ok")
		return cert, nil
	case "acme":
		if e.acme == nil {
			e.observe("acme_error")
			return nil, fmt.Errorf("%w: %s", errACMEUnavailable, hostname)
		}
		cert, err := e.acme.GetCertificate(hello)
		if err != nil {
			e.observe("acme_error")
			return nil, err
		}
		e.observe("ok")
		return cert, nil
	default:
		e.observe("tls_disabled")
		return nil, fmt.Errorf("%w: %s", errTLSDisabled, hostname)
	}
}

// HTTPHandler 把已知站点的 HTTP 请求 301 跳转到 HTTPS；
// ACME HTTP-01 校验路径不跳转，未启用 TLS 的站点继续按明文代理。
func (e *TLSEngine) HTTPHandler(next http.Handler, httpsPort int) http.Handler {
	fallback := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, acmeChallengePath) {
			http.NotFound(w, r)
			return
		}
		mode, ok := e.proxy.TLSMode(requestHostname(r.Host))
		if !ok || mode == "off" {
			next.ServeHTTP(w, r)
			return
		}
		http.Redirect(w, r, redirectURL(r.Host, httpsPort, r.URL.RequestURI()), http.StatusMovedPermanently)
	})
	if e.acme != nil {
		return e.acme.HTTPHandler(fallback)
	}
	return fallback
}

func (e *TLSEngine) observe(result string) {
	if e.metrics != nil {
		e.metrics.ObserveTLS(result)
	}
}

func (e *TLSEngine) staticCertificate(hostname string) (*tls.Certificate, error) {
	certPath := filepath.Join(e.certDir, hostname+".crt")
	keyPath := filepath.Join(e.certDir, hostname+".key")
	info, err := os.Stat(certPath)
	if err != nil {
		e.mu.Lock()
		cached := e.certs[hostname]
		e.mu.Unlock()
		if cached != nil {
			return cached.cert, nil
		}
		return nil, fmt.Errorf("%w: %s", errCertificateMissing, hostname)
	}
	e.mu.Lock()
	cached := e.certs[hostname]
	e.mu.Unlock()
	if cached != nil && cached.modTime == info.ModTime().UnixNano() {
		return cached.cert, nil
	}
	if err := checkPrivateKeyPerms(keyPath); err != nil {
		return nil, err
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("%w: 加载 %s 失败: %v", errCertificateMissing, hostname, err)
	}
	item := &staticCert{cert: &pair, modTime: info.ModTime().UnixNano()}
	e.mu.Lock()
	e.certs[hostname] = item
	e.mu.Unlock()
	return &pair, nil
}

func (e *TLSEngine) loadStatic(hostname string) (*staticCert, error) {
	certPath := filepath.Join(e.certDir, hostname+".crt")
	keyPath := filepath.Join(e.certDir, hostname+".key")
	info, err := os.Stat(certPath)
	if err != nil {
		return nil, err
	}
	if err := checkPrivateKeyPerms(keyPath); err != nil {
		return nil, err
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	return &staticCert{cert: &pair, modTime: info.ModTime().UnixNano()}, nil
}

// checkPrivateKeyPerms 拒绝组内或其他用户可读的私钥；Windows 使用 ACL，跳过 POSIX 位检查。
func checkPrivateKeyPerms(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%w: 私钥不可读: %v", errCertificateMissing, err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%w: 私钥 %s 权限为 %#o，必须为 0600", errCertificateMissing, path, perm)
	}
	return nil
}

func isACMEALPN(hello *tls.ClientHelloInfo) bool {
	for _, proto := range hello.SupportedProtos {
		if proto == acmeALPNProto {
			return true
		}
	}
	return false
}

// redirectURL 拼接 HTTPS 跳转地址；默认 443 端口不写入 URL。
func redirectURL(rawHost string, httpsPort int, uri string) string {
	host := requestHostname(rawHost)
	if httpsPort == 443 {
		return "https://" + host + uri
	}
	return "https://" + net.JoinHostPort(host, strconv.Itoa(httpsPort)) + uri
}

// NewACMEHostPolicy 只允许 tls_mode=acme 的已验证域名申请证书，
// 防止为未接入或已停用域名触发签发，避免占满 ACME 配额。
func NewACMEHostPolicy(proxy *Proxy) func(context.Context, string) error {
	return func(_ context.Context, host string) error {
		hostname, err := NormalizeHostname(host)
		if err != nil {
			return err
		}
		mode, ok := proxy.TLSMode(hostname)
		if !ok {
			return fmt.Errorf("%w: %s", errUnknownSNI, hostname)
		}
		if mode != "acme" {
			return fmt.Errorf("%w: %s", errACMEUnavailable, hostname)
		}
		return nil
	}
}
