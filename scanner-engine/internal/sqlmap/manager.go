package sqlmap

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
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
	healthCacheTTL       = 2 * time.Second
)

// apiLauncher 是 sqlmapapi 的引导脚本：随机口令经 stdin 注入，进程命令行中不含任何凭据。
// 脚本按 sqlmapapi.py main() 的初始化顺序完成补丁、交叉引用与路径设置后启动 REST server。
const apiLauncher = `import logging
import sys

import sqlmapapi
from lib.core.common import setPaths
from lib.core.data import logger
from lib.core.patch import dirtyPatches
from lib.core.patch import resolveCrossReferences
from lib.utils.api import server

dirtyPatches()
resolveCrossReferences()
logger.setLevel(logging.DEBUG)
setPaths(sqlmapapi.modulePath())

password = sys.stdin.readline().strip()
if not password:
    sys.exit("missing sqlmapapi password on stdin")

server(sys.argv[1], int(sys.argv[2]), username=sys.argv[3], password=password)
`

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
	startTime time.Time

	pythonExe string
	pythonErr error

	client *http.Client

	// mu 保护全部可变字段（cmd/username/password/startTime）与健康缓存。
	// 健康探测在锁外执行，避免网络等待阻塞状态查询与启停操作。
	mu       sync.Mutex
	healthOK bool
	healthAt time.Time
}

// NewManager 创建 manager 实例。
// sqlmapRoot 为 sqlmap 源码根目录（相对或绝对路径）。
// 高危选项不提供全局放行开关，只能通过审批后的受控利用模块执行。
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

// Start 启动 sqlmapapi 子进程。
// 口令通过 stdin 注入后立即关闭，不写入命令行参数，也不落盘。
func (m *Manager) Start() error {
	if m.pythonErr != nil {
		return fmt.Errorf("python interpreter unavailable: %w", m.pythonErr)
	}

	// 已运行则跳过；健康探测带缓存，避免重复回源。
	if m.IsRunning() {
		return nil
	}

	m.mu.Lock()
	if m.cmd != nil {
		// 进程存在但健康探测未通过（可能仍在启动），交由后续请求重试。
		m.mu.Unlock()
		return nil
	}

	absRoot, err := filepath.Abs(m.sqlmapRoot)
	if err != nil {
		m.mu.Unlock()
		return fmt.Errorf("resolve sqlmap root: %w", err)
	}
	apiScript := filepath.Join(absRoot, "sqlmapapi.py")
	if _, err := os.Stat(apiScript); os.IsNotExist(err) {
		m.mu.Unlock()
		return fmt.Errorf("sqlmapapi.py not found at %s", apiScript)
	}

	// 预创建 sqlmap 输出/历史目录（项目内路径，避免 %LOCALAPPDATA% 权限问题）
	m.ensureSqlmapDirs()

	password := m.generatePassword()
	m.password = password
	host, port, username := m.host, m.port, m.username

	cmd := exec.Command(m.pythonExe, "-c", apiLauncher, host, strconv.Itoa(port), username)
	cmd.Dir = absRoot
	cmd.Stdin = strings.NewReader(password + "\n")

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

	if err := cmd.Start(); err != nil {
		m.mu.Unlock()
		return fmt.Errorf("start sqlmapapi subprocess: %w", err)
	}

	m.cmd = cmd
	m.startTime = time.Now()
	m.healthOK = false
	m.healthAt = time.Time{}
	m.mu.Unlock()

	// 由单一协程持有 Wait，负责进程回收与状态清理，避免重复 Wait 与僵尸进程。
	go m.watchProcess(cmd)

	if err := m.waitHealthy(); err != nil {
		_ = cmd.Process.Kill()
		m.mu.Lock()
		if m.cmd == cmd {
			m.cmd = nil
		}
		m.mu.Unlock()
		return fmt.Errorf("sqlmapapi health check failed: %w", err)
	}

	return nil
}

// watchProcess 等待子进程退出并清理状态；Wait 仅在此处调用一次。
func (m *Manager) watchProcess(cmd *exec.Cmd) {
	err := cmd.Wait()
	m.mu.Lock()
	if m.cmd == cmd {
		m.cmd = nil
		m.healthOK = false
		m.healthAt = time.Time{}
	}
	m.mu.Unlock()
	if err != nil {
		log.Printf("[SQLMap] sqlmapapi exited: %v\n", err)
	}
}

// waitHealthy 启动后轮询 /version 直至可用或超时
func (m *Manager) waitHealthy() error {
	var lastErr error
	for i := 0; i < healthRetryTimes*4; i++ { // 4*3=12 次尝试，每次 500ms，最长 6s
		if m.probeVersion() {
			m.mu.Lock()
			m.healthOK = true
			m.healthAt = time.Now()
			m.mu.Unlock()
			return nil
		}
		lastErr = fmt.Errorf("sqlmapapi not responding at %s", m.BaseURL())
		time.Sleep(healthRetryInterval)
	}
	return lastErr
}

// isHealthy 返回带缓存的健康状态，避免每个转发请求都回源探测。
func (m *Manager) isHealthy() bool {
	m.mu.Lock()
	if !m.healthAt.IsZero() && time.Since(m.healthAt) < healthCacheTTL {
		ok := m.healthOK
		m.mu.Unlock()
		return ok
	}
	m.mu.Unlock()

	ok := m.probeVersion()
	m.mu.Lock()
	m.healthOK = ok
	m.healthAt = time.Now()
	m.mu.Unlock()
	return ok
}

// probeVersion 探测 sqlmapapi /version 端点。
func (m *Manager) probeVersion() bool {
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
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4*1024))
	return resp.StatusCode == http.StatusOK
}

// IsRunning 返回子进程存活状态；健康探测结果缓存 2 秒。
func (m *Manager) IsRunning() bool {
	m.mu.Lock()
	cmd := m.cmd
	m.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return false
	}
	return m.isHealthy()
}

// Stop 停止子进程并等待监控协程完成回收。
func (m *Manager) Stop() error {
	m.mu.Lock()
	cmd := m.cmd
	m.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return nil
	}

	pid := cmd.Process.Pid
	_ = cmd.Process.Kill()
	if !m.waitProcessGone(cmd, 3*time.Second) {
		return fmt.Errorf("sqlmapapi process (pid=%d) did not exit in time", pid)
	}
	return nil
}

// waitProcessGone 等待监控协程完成 Wait 并从状态中移除进程。
func (m *Manager) waitProcessGone(cmd *exec.Cmd, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		current := m.cmd
		m.mu.Unlock()
		if current != cmd {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

// BaseURL 返回 sqlmapapi 的 base URL
func (m *Manager) BaseURL() string {
	m.mu.Lock()
	host, port := m.host, m.port
	m.mu.Unlock()
	return fmt.Sprintf("http://%s:%d", host, port)
}

// attachAuth 给请求附加 BasicAuth
func (m *Manager) attachAuth(req *http.Request) {
	m.mu.Lock()
	user, pass := m.username, m.password
	m.mu.Unlock()
	if user != "" && pass != "" {
		req.SetBasicAuth(user, pass)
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
	m.mu.Lock()
	cmd := m.cmd
	s := Status{
		Host:       m.host,
		Port:       m.port,
		Python:     m.pythonExe,
		StartedAt:  m.startTime,
		SqlmapRoot: m.sqlmapRoot,
	}
	m.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		s.PID = cmd.Process.Pid
	}
	s.Running = m.IsRunning()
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
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.username, m.password
}
