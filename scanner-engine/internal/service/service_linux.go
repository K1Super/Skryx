//go:build linux

package service

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const unitDir = "/etc/systemd/system"

// Name 返回 systemd unit 文件名。
func Name(mode string) (string, error) {
	mode, err := ParseMode(mode)
	if err != nil {
		return "", err
	}
	return "skryx-" + mode + ".service", nil
}

// Run 在 Linux 上直接前台执行；systemd 由 ExecStart 拉起，不使用 SCM 协议。
func Run(mode string, run func(ctx context.Context) int) error {
	if _, err := Name(mode); err != nil {
		return err
	}
	if code := run(context.Background()); code != 0 {
		return fmt.Errorf("%s 退出码 %d", mode, code)
	}
	return nil
}

// Install 生成 systemd unit 并启用；需要 root 权限。
func Install(mode string) error {
	unit, err := Name(mode)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("定位可执行文件失败: %w", err)
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		return fmt.Errorf("解析可执行文件路径失败: %w", err)
	}
	root := filepath.Dir(exe)
	content := fmt.Sprintf(`[Unit]
Description=%s
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%s
EnvironmentFile=-%s/.env.local
ExecStart=%s %s
Restart=on-failure
RestartSec=5s
LimitNOFILE=65536
KillSignal=SIGTERM
TimeoutStopSec=30s

[Install]
WantedBy=multi-user.target
`, Description(mode), root, root, exe, mode)
	target := filepath.Join(unitDir, unit)
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		return fmt.Errorf("写入 %s 失败（需要 root）: %w", target, err)
	}
	if err := runSystemctl("daemon-reload"); err != nil {
		return err
	}
	if err := runSystemctl("enable", "--now", unit); err != nil {
		return err
	}
	return nil
}

// Uninstall 停止、禁用并删除 unit；不存在时视为成功。
func Uninstall(mode string) error {
	unit, err := Name(mode)
	if err != nil {
		return err
	}
	target := filepath.Join(unitDir, unit)
	if _, err := os.Stat(target); err != nil {
		return nil
	}
	_ = runSystemctl("disable", "--now", unit)
	if err := os.Remove(target); err != nil {
		return fmt.Errorf("删除 %s 失败（需要 root）: %w", target, err)
	}
	return runSystemctl("daemon-reload")
}

// Status 返回 systemd 服务状态；unit 未安装时返回 not-installed。
func Status(mode string) (string, error) {
	unit, err := Name(mode)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(unitDir, unit)); err != nil {
		return "not-installed", nil
	}
	output, err := exec.Command("systemctl", "is-active", unit).Output()
	state := strings.TrimSpace(string(output))
	if state == "" {
		state = "unknown"
	}
	if err != nil && state != "inactive" && state != "failed" {
		return state, nil
	}
	return state, nil
}

func runSystemctl(args ...string) error {
	command := exec.Command("systemctl", args...)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s 失败（需要 root）: %s", strings.Join(args, " "), strings.TrimSpace(string(output)))
	}
	return nil
}
