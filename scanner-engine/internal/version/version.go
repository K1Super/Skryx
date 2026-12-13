package version

import (
	"os"
	"path/filepath"
	"strings"
)

// Value 由构建脚本通过 -ldflags 注入；未注入时回退读取仓库根目录的 VERSION。
var Value = "dev"

// String 返回当前构建版本。
func String() string {
	if value := strings.TrimSpace(Value); value != "" && value != "dev" {
		return value
	}
	if value := fromFile(); value != "" {
		return value
	}
	return "dev"
}

// fromFile 依次从工作目录、上级目录与可执行文件目录查找 VERSION。
func fromFile() string {
	candidates := []string{
		"VERSION",
		filepath.Join("..", "VERSION"),
	}
	if executable, err := os.Executable(); err == nil {
		dir := filepath.Dir(executable)
		candidates = append(candidates,
			filepath.Join(dir, "VERSION"),
			filepath.Join(dir, "..", "VERSION"),
		)
	}
	for _, path := range candidates {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if value := strings.TrimSpace(string(data)); value != "" {
			return value
		}
	}
	return ""
}
