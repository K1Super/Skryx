//go:build windows

package service

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Name 返回 Windows 服务名。
func Name(mode string) (string, error) {
	mode, err := ParseMode(mode)
	if err != nil {
		return "", err
	}
	if mode == ModeShield {
		return "SkryxShield", nil
	}
	return "SkryxServe", nil
}

// Run 以 Windows 服务方式运行；SCM 停止时取消 ctx 并等待进程退出。
func Run(mode string, run func(ctx context.Context) int) error {
	name, err := Name(mode)
	if err != nil {
		return err
	}
	prepareServiceProcess(mode)
	return svc.Run(name, &handler{run: run})
}

// Install 注册自动启动服务，ImagePath 为 "<exe> service run <mode>"。
func Install(mode string) error {
	name, err := Name(mode)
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
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("连接 Windows 服务管理器失败（需要管理员权限）: %w", err)
	}
	defer func() { _ = manager.Disconnect() }()
	if existing, openErr := manager.OpenService(name); openErr == nil {
		existing.Close()
		return fmt.Errorf("服务 %s 已存在，请先执行 service uninstall %s", name, mode)
	}
	created, err := manager.CreateService(name, exe, mgr.Config{
		DisplayName: DisplayName(mode),
		Description: Description(mode),
		StartType:   mgr.StartAutomatic,
	}, "service", "run", mode)
	if err != nil {
		return fmt.Errorf("创建服务失败（需要管理员权限）: %w", err)
	}
	created.Close()
	// 失败自动重启；策略配置失败不影响注册结果。
	_ = exec.Command("sc.exe", "failure", name, "reset=", "86400",
		"actions=", "restart/5000/restart/15000/restart/60000").Run()
	return nil
}

// Uninstall 停止并删除服务；服务不存在时视为成功，保证幂等。
func Uninstall(mode string) error {
	name, err := Name(mode)
	if err != nil {
		return err
	}
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("连接 Windows 服务管理器失败（需要管理员权限）: %w", err)
	}
	defer func() { _ = manager.Disconnect() }()
	service, err := manager.OpenService(name)
	if err != nil {
		return nil
	}
	defer service.Close()
	status, err := service.Query()
	if err == nil && status.State != svc.Stopped {
		_, _ = service.Control(svc.Stop)
		waitStopped(service, 15*time.Second)
	}
	if err := service.Delete(); err != nil {
		return fmt.Errorf("删除服务失败（需要管理员权限）: %w", err)
	}
	return nil
}

// Status 返回 running/stopped 等状态；未安装时返回 not-installed。
// 服务管理器连接被拒绝时回退到 sc.exe 查询，保证普通用户可以查看状态。
func Status(mode string) (string, error) {
	name, err := Name(mode)
	if err != nil {
		return "", err
	}
	manager, err := mgr.Connect()
	if err != nil {
		return queryStatusWithSC(name)
	}
	defer func() { _ = manager.Disconnect() }()
	service, err := manager.OpenService(name)
	if err != nil {
		return "not-installed", nil
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return "", fmt.Errorf("查询服务状态失败: %w", err)
	}
	return stateText(status.State), nil
}

var scStatePattern = regexp.MustCompile(`(?m)(?:STATE|状态)\s*:\s*(\d+)`)

func queryStatusWithSC(name string) (string, error) {
	output, err := exec.Command("sc.exe", "query", name).CombinedOutput()
	text := string(output)
	if err != nil {
		if strings.Contains(text, "1060") {
			return "not-installed", nil
		}
		return "", fmt.Errorf("查询服务状态失败: %s", strings.TrimSpace(text))
	}
	match := scStatePattern.FindStringSubmatch(text)
	if len(match) != 2 {
		return "unknown", nil
	}
	switch match[1] {
	case "1":
		return "stopped", nil
	case "2":
		return "start-pending", nil
	case "3":
		return "stop-pending", nil
	case "4":
		return "running", nil
	case "5":
		return "continue-pending", nil
	case "6":
		return "pause-pending", nil
	case "7":
		return "paused", nil
	default:
		return "unknown", nil
	}
}

type handler struct {
	run func(ctx context.Context) int
}

func (h *handler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- h.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case code := <-done:
			return false, uint32(code)
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				status <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(30 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// prepareServiceProcess 把工作目录切到可执行文件目录，并把日志写入 logs/service-<mode>.log。
// SCM 启动的进程默认工作目录是 System32，不能用于读取 config.yaml 与 .env.local。
func prepareServiceProcess(mode string) {
	if exe, err := os.Executable(); err == nil {
		_ = os.Chdir(filepath.Dir(exe))
	}
	if err := os.MkdirAll("logs", 0o755); err != nil {
		return
	}
	file, err := os.OpenFile(filepath.Join("logs", "service-"+mode+".log"),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	os.Stdout = file
	os.Stderr = file
}

func waitStopped(service *mgr.Service, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		status, err := service.Query()
		if err != nil || status.State == svc.Stopped {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func stateText(state svc.State) string {
	switch state {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "start-pending"
	case svc.StopPending:
		return "stop-pending"
	case svc.Running:
		return "running"
	case svc.ContinuePending:
		return "continue-pending"
	case svc.PausePending:
		return "pause-pending"
	case svc.Paused:
		return "paused"
	default:
		return "unknown"
	}
}
