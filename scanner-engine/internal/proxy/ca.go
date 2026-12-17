package proxy

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// GenerateCA 生成被动代理 MITM 所需的 CA 证书与私钥。
// 已存在任一文件时拒绝覆盖，避免意外替换已安装到信任根的 CA。
func GenerateCA(certPath, keyPath string) error {
	for _, path := range []string{certPath, keyPath} {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("文件已存在，拒绝覆盖: %s", path)
		}
	}

	privateKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Skryx MITM CA",
			Organization: []string{"Skryx"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	if certPEM == nil || keyPEM == nil {
		return fmt.Errorf("编码 CA PEM 失败")
	}

	if dir := filepath.Dir(certPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		_ = os.Remove(certPath)
		return err
	}
	// 私钥权限无法收紧时删除产物，避免留下可被其它用户读取的中间人密钥。
	if err := restrictPrivateKey(keyPath); err != nil {
		_ = os.Remove(certPath)
		_ = os.Remove(keyPath)
		return err
	}
	return nil
}

// restrictPrivateKey 收紧私钥文件权限。
// Windows 的 0600 位不生效，改为移除 ACL 继承并只授予当前用户读取权限。
func restrictPrivateKey(path string) error {
	if runtime.GOOS != "windows" {
		return os.Chmod(path, 0o600)
	}
	user := os.Getenv("USERNAME")
	if user == "" {
		return fmt.Errorf("无法确定当前用户，拒绝生成未受保护的 CA 私钥")
	}
	out, err := exec.Command("icacls", path, "/inheritance:r", "/grant:r", user+":R").CombinedOutput()
	if err != nil {
		return fmt.Errorf("设置 CA 私钥 ACL 失败: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
