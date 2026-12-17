package shield

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// EnsureAdminToken 在文件不存在时生成一次性管理令牌；serve 启动时调用。
func EnsureAdminToken(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", errors.New("管理令牌路径不能为空")
	}
	if data, err := os.ReadFile(path); err == nil {
		if token := strings.TrimSpace(string(data)); token != "" {
			return token, nil
		}
	}
	buffer := make([]byte, 32)
	if _, err := rand.Read(buffer); err != nil {
		return "", fmt.Errorf("生成 shield 管理令牌失败: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(buffer)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", fmt.Errorf("创建 shield 数据目录失败: %w", err)
	}
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("写入 shield 管理令牌失败: %w", err)
	}
	return token, nil
}

// LoadAdminToken 读取 serve 生成的管理令牌；缺失时拒绝启动。
func LoadAdminToken(path string) (string, error) {
	data, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return "", fmt.Errorf("读取 shield 管理令牌失败（请先启动 skryx serve 生成）: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", errors.New("shield 管理令牌为空，请先启动 skryx serve")
	}
	return token, nil
}
