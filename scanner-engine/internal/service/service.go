// Package service 把控制面与防护数据面注册为系统服务：
// Windows 使用 SCM（golang.org/x/sys/windows/svc），Linux 生成 systemd unit。
package service

import "fmt"

// 服务模式与 `skryx serve` / `skryx shield` 子命令一致。
const (
	ModeServe  = "serve"
	ModeShield = "shield"
)

// ParseMode 校验服务模式。
func ParseMode(value string) (string, error) {
	switch value {
	case ModeServe, ModeShield:
		return value, nil
	default:
		return "", fmt.Errorf("未知服务模式 %q，仅支持 serve 或 shield", value)
	}
}

// Description 返回服务描述。
func Description(mode string) string {
	switch mode {
	case ModeShield:
		return "Skryx 防护数据面：反向代理、WAF 与防护事件"
	default:
		return "Skryx 控制面：API、控制台、扫描 worker 与被动代理"
	}
}

// DisplayName 返回 Windows 服务显示名。
func DisplayName(mode string) string {
	if mode == ModeShield {
		return "Skryx Shield Data Plane"
	}
	return "Skryx Control Plane"
}
