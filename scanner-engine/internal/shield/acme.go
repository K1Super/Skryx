package shield

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"strings"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// ACMEProvider 封装 autocert：证书缓存目录 0700、私钥由 autocert 以 0600 写入。
type ACMEProvider struct {
	manager *autocert.Manager
}

// NewACMEProvider 创建 ACME 客户端；hostPolicy 只允许已验证的 ACME 站点域名。
// directory 为空时使用 autocert 默认目录（Let's Encrypt 生产环境）。
func NewACMEProvider(cacheDir, email, directory string, hostPolicy func(context.Context, string) error) (*ACMEProvider, error) {
	if strings.TrimSpace(email) == "" {
		return nil, fmt.Errorf("ACME 启用时必须提供联系邮箱")
	}
	if strings.TrimSpace(cacheDir) == "" {
		return nil, fmt.Errorf("ACME 缓存目录不能为空")
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建 ACME 缓存目录失败: %w", err)
	}
	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(cacheDir),
		Email:      strings.TrimSpace(email),
		HostPolicy: hostPolicy,
	}
	if directory = strings.TrimSpace(directory); directory != "" {
		manager.Client = &acme.Client{DirectoryURL: directory}
	}
	return &ACMEProvider{manager: manager}, nil
}

// GetCertificate 走 autocert 签发或复用缓存证书。
func (a *ACMEProvider) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return a.manager.GetCertificate(hello)
}

// HTTPHandler 处理 ACME HTTP-01 校验，其余请求交给 fallback。
func (a *ACMEProvider) HTTPHandler(fallback http.Handler) http.Handler {
	return a.manager.HTTPHandler(fallback)
}
