package sqlmap

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

/**
 * Manager - sqlmapapi 子进程生命周期管理器
 *
 * 职责：
 *   1. 自动探测 Python 解释器（python → python3）
 *   2. 启动 sqlmapapi.py REST API 子进程（默认 127.0.0.1:8775）
 *   3. 自动生成随机 BasicAuth 用户名/密码（sqlmapapi 强制要求）
 *   4. 健康检查 / 自动重启
 *   5. 优雅停止
 *
 * 设计约束：
 *   - 子进程工作目录必须是 sqlmap/ 源码根，确保 lib/ plugins/ tamper/ 可被导入
 *   - 启动后通过 GET /version 验证可用性，失败重试 3 次
 *   - 凭据通过 ProxyHandler 注入到反向代理的 Authorization 头，前端无感
 */

const (
	defaultSqlmapAPIPort = 8775
	defaultSqlmapAPIHost = "127.0.0.1"
	defaultUsername      = "dso"
	healthRetryTimes     = 3
	healthRetryInterval  = 500 * time.Millisecond
	startupTimeout       = 10 * time.Second
)

// Manager 管理 sqlmapapi 子进程
type Manager struct {
	sqlmapRoot string
	host       string
	port       int
	username   string
	password   string

	// sqlmapHomeDir 是项目内的 sqlmap 数据根目录（覆盖默认 %LOCALAPPDATA%）
	// 在 ensureSqlmapDirs() 中计算，在 Start() 中作为子进程 LOCALAPPDATA 环境变量
	sqlmapHomeDir string

	cmd       *exec.Cmd
	processMu sync.RWMutex
	startTime time.Time

	pythonExe string
	pythonErr error

	client *http.Client
	mu     sync.Mutex
}

// NewManager 创建 manager 实例
// sqlmapRoot 为 sqlmap 源码根目录（相对或绝对路径）
func NewManager(sqlmapRoot string) *Manager {
	m := &Manager{
		sqlmapRoot: sqlmapRoot,
		host:       defaultSqlmapAPIHost,
		port:       defaultSqlmapAPIPort,
		username:   defaultUsername,
		client:     &http.Client{Timeout: 5 * time.Second},
	}
	m.pythonExe, m.pythonErr = m.detectPython()
	return m
}

// detectPython 自动探测 Python 解释器
// 优先级：python → python3 → py
func (m *Manager) detectPython() (string, error) {
	candidates := []string{"python", "python3"}
	if runtime.GOOS == "windows" {
		candidates = append([]string{"python", "py", "python3"}, "")
	}
	for _, name := range candidates {
		if name == "" {
			continue
		}
		path, err := exec.LookPath(name)
		if err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("python interpreter not found in PATH (tried: %s)", strings.Join(candidates, ", "))
}

// generatePassword 生成 16 字节随机密码
func (m *Manager) generatePassword() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ensureSqlmapDirs 预创建 sqlmap 输出/历史目录
//
// sqlmap 在 Windows 上硬编码使用 %LOCALAPPDATA%/sqlmap/{output,history}（见
// sqlmap/lib/core/common.py:1610），该路径在某些 Windows 环境下会因权限问题
// 导致子进程写入失败，sqlmap 会降级到临时目录，造成扫描结果不可持久化。
//
// 本函数采用项目内目录作为 sqlmap 数据根：在 sqlmapRoot 同级创建 `.sqlmap-home/`，
// 启动子进程时通过覆盖 LOCALAPPDATA 环境变量让 sqlmap 使用此目录。
// 项目目录当前用户有完全控制权，彻底避免权限问题。
//
// 目录结构：
//
//	<absSqlmapRoot>/../.sqlmap-home/sqlmap/output/   扫描结果、dump 数据
//	<absSqlmapRoot>/../.sqlmap-home/sqlmap/history/  会话历史（用于 --session-file 恢复）
func (m *Manager) ensureSqlmapDirs() {
	// 计算项目内的 sqlmap 数据根目录：scanner-engine/.sqlmap-home
	absRoot, err := filepath.Abs(m.sqlmapRoot)
	if err != nil {
		log.Printf("[SQLMap] warn: resolve sqlmap root failed: %v\n", err)
		return
	}
	// sqlmapRoot 是 scanner-engine/sqlmap，项目数据目录放在 scanner-engine/.sqlmap-home
	projectDataRoot := filepath.Join(filepath.Dir(absRoot), ".sqlmap-home")

	// sqlmap 在 LOCALAPPDATA 下会再创建一层 "sqlmap" 子目录
	// 所以我们设置 LOCALAPPDATA=<projectDataRoot>，sqlmap 会用 <projectDataRoot>/sqlmap/output
	sqlmapHomeDir := filepath.Join(projectDataRoot, "sqlmap")

	// 需要预创建的子目录列表
	subDirs := []string{
		projectDataRoot,
		sqlmapHomeDir,
		filepath.Join(sqlmapHomeDir, "output"),
		filepath.Join(sqlmapHomeDir, "history"),
	}

	for _, dir := range subDirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			log.Printf("[SQLMap] warn: mkdir %s failed: %v\n", dir, err)
			continue
		}
	}

	// 缓存路径，供 Start() 设置环境变量使用
	m.sqlmapHomeDir = projectDataRoot
}

// Start 启动 sqlmapapi 子进程
func (m *Manager) Start() error {
	if m.pythonErr != nil {
		return fmt.Errorf("python interpreter unavailable: %w", m.pythonErr)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// 已运行则跳过
	if m.IsRunning() {
		return nil
	}

	// 解析绝对路径
	absRoot, err := filepath.Abs(m.sqlmapRoot)
	if err != nil {
		return fmt.Errorf("resolve sqlmap root: %w", err)
	}
	apiScript := filepath.Join(absRoot, "sqlmapapi.py")
	if _, err := os.Stat(apiScript); os.IsNotExist(err) {
		return fmt.Errorf("sqlmapapi.py not found at %s", apiScript)
	}

	// 预创建 sqlmap 输出/历史目录（项目内路径，避免 %LOCALAPPDATA% 权限问题）
	m.ensureSqlmapDirs()

	// 生成新密码
	m.password = m.generatePassword()

	cmd := exec.Command(m.pythonExe, apiScript,
		"-s",
		"-H", m.host,
		"-p", fmt.Sprintf("%d", m.port),
		"--username", m.username,
		"--password", m.password,
	)
	cmd.Dir = absRoot

	// 构造子进程环境变量：继承父进程 + 覆盖 LOCALAPPDATA 指向项目内目录
	// 这样 sqlmap 会使用 <projectDataRoot>/sqlmap/output 作为输出目录
	cmdEnv := os.Environ()
	if m.sqlmapHomeDir != "" {
		cmdEnv = append(cmdEnv, fmt.Sprintf("LOCALAPPDATA=%s", m.sqlmapHomeDir))
	}
	cmd.Env = cmdEnv

	// 把子进程 stdout/stderr 重定向到当前进程，便于排查启动失败
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	// Windows 上需要设置 CREATE_NEW_PROCESS_GROUP 才能优雅 Ctrl+C
	// 但因为我们用 Kill() 终止，所以此处不做特殊处理

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start sqlmapapi subprocess: %w", err)
	}

	m.cmd = cmd
	m.startTime = time.Now()

	// 健康检查（重试）
	if err := m.waitHealthy(); err != nil {
		// 启动失败，清理子进程
		_ = cmd.Process.Kill()
		m.cmd = nil
		return fmt.Errorf("sqlmapapi health check failed: %w", err)
	}

	return nil
}

// waitHealthy 启动后轮询 /version 直至可用或超时
func (m *Manager) waitHealthy() error {
	var lastErr error
	for i := 0; i < healthRetryTimes*4; i++ { // 4*3=12 次尝试，每次 500ms，最长 6s
		if m.isHealthy() {
			return nil
		}
		lastErr = fmt.Errorf("sqlmapapi not responding at %s", m.BaseURL())
		time.Sleep(healthRetryInterval)
	}
	return lastErr
}

// isHealthy 探测 sqlmapapi /version 端点
func (m *Manager) isHealthy() bool {
	req, err := http.NewRequest(http.MethodGet, m.BaseURL()+"/version", nil)
	if err != nil {
		return false
	}
	m.attachAuth(req)
	resp, err := m.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// IsRunning 返回子进程存活状态
func (m *Manager) IsRunning() bool {
	m.processMu.RLock()
	defer m.processMu.RUnlock()
	if m.cmd == nil || m.cmd.Process == nil {
		return false
	}
	// 通过 Process.Signal(Signal 0) 检测进程是否仍存活
	// 跨平台做法：尝试 Signal(syscall.Signal(0)) 在 Windows 上不支持，改用 os.FindProcess + 状态判断
	// 更简洁的做法：探测 sqlmapapi /version 端点
	return m.isHealthy()
}

// Stop 优雅停止子进程
func (m *Manager) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.cmd == nil || m.cmd.Process == nil {
		return nil
	}

	// 先尝试 sqlmapapi 的 /scan/<id>/kill 不适用，直接 Kill 进程
	pid := m.cmd.Process.Pid
	if err := m.cmd.Process.Kill(); err != nil {
		return fmt.Errorf("kill sqlmapapi process (pid=%d): %w", pid, err)
	}

	// 等待进程退出，避免僵尸
	done := make(chan error, 1)
	go func() {
		done <- m.cmd.Wait()
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		// 超时仍不退出，强制忽略
	}

	m.cmd = nil
	return nil
}

// Restart 重启子进程
func (m *Manager) Restart() error {
	if err := m.Stop(); err != nil {
		return err
	}
	return m.Start()
}

// BaseURL 返回 sqlmapapi 的 base URL
func (m *Manager) BaseURL() string {
	return fmt.Sprintf("http://%s:%d", m.host, m.port)
}

// attachAuth 给请求附加 BasicAuth
func (m *Manager) attachAuth(req *http.Request) {
	if m.username != "" && m.password != "" {
		req.SetBasicAuth(m.username, m.password)
	}
}

// Status 返回 manager 状态
type Status struct {
	Running    bool      `json:"running"`
	Host       string    `json:"host"`
	Port       int       `json:"port"`
	PID        int       `json:"pid,omitempty"`
	Python     string    `json:"python"`
	StartedAt  time.Time `json:"started_at,omitempty"`
	SqlmapRoot string    `json:"sqlmap_root"`
	Version    string    `json:"version,omitempty"`
}

// GetStatus 返回当前状态
func (m *Manager) GetStatus() Status {
	m.processMu.RLock()
	defer m.processMu.RUnlock()
	s := Status{
		Running:    m.IsRunning(),
		Host:       m.host,
		Port:       m.port,
		Python:     m.pythonExe,
		StartedAt:  m.startTime,
		SqlmapRoot: m.sqlmapRoot,
	}
	if m.cmd != nil && m.cmd.Process != nil {
		s.PID = m.cmd.Process.Pid
	}
	if s.Running {
		s.Version = m.fetchVersion()
	}
	return s
}

// fetchVersion 获取 sqlmap 版本号
func (m *Manager) fetchVersion() string {
	req, err := http.NewRequest(http.MethodGet, m.BaseURL()+"/version", nil)
	if err != nil {
		return ""
	}
	m.attachAuth(req)
	resp, err := m.client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var v struct {
		Success    bool   `json:"success"`
		Version    string `json:"version"`
		APIVersion int    `json:"api_version"`
	}
	if err := jsonDecode(resp.Body, &v); err != nil {
		return ""
	}
	return v.Version
}

// Credentials 暴露给 proxy.go 使用
func (m *Manager) Credentials() (string, string) {
	return m.username, m.password
}
