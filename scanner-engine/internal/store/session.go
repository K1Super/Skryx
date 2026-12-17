package store

import (
	"strings"

	"skryx/scanner/models"
)

// sanitizeLoginForConfig 保留登录流程结构，但脱敏正文与凭据类请求头，
// 避免任务快照把明文口令写入数据库。
func sanitizeLoginForConfig(login *models.ScanLogin) *models.ScanLogin {
	if login == nil {
		return nil
	}
	clean := &models.ScanLogin{
		SuccessStatus:   login.SuccessStatus,
		SuccessContains: login.SuccessContains,
	}
	for _, step := range login.Steps {
		copied := step
		if strings.TrimSpace(copied.Body) != "" {
			copied.Body = "***"
		}
		if len(copied.Headers) > 0 {
			headers := make(map[string]string, len(copied.Headers))
			for key, value := range copied.Headers {
				if isSensitiveHeaderName(key) {
					headers[key] = "***"
					continue
				}
				headers[key] = value
			}
			copied.Headers = headers
		}
		if len(copied.Extract) > 0 {
			copied.Extract = append([]models.ScanLoginExtract(nil), copied.Extract...)
		}
		clean.Steps = append(clean.Steps, copied)
	}
	return clean
}

func isSensitiveHeaderName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization", "proxy-authorization", "cookie", "set-cookie":
		return true
	}
	return strings.Contains(lower, "token") || strings.Contains(lower, "secret") ||
		strings.Contains(lower, "password") || strings.Contains(lower, "api-key") ||
		strings.Contains(lower, "apikey")
}
