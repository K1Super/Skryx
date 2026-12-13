package sqlmap

/**
 * lifecycle.go - sqlmapapi 子进程启停钩子
 *
 * 在 scanner-engine 主程序启动时调用 InitSqlMap() 拉起子进程，
 * 在主程序退出时调用 ShutdownSqlMap() 优雅终止。
 *
 * 启动失败不会阻断引擎主流程，仅记录日志；
 * 前端通过 /api/sqlmap/status 接口可观察子进程状态。
 */

import (
	"fmt"
	"log"
)

// InitSqlMap 初始化并启动 sqlmapapi 子进程
// 失败不阻断主流程，返回 error 仅供日志记录
func InitSqlMap(m *Manager) error {
	if m == nil {
		return fmt.Errorf("sqlmap manager is nil")
	}
	if err := m.Start(); err != nil {
		// 启动失败不致命：UI 会通过 /api/sqlmap/status 显示降级状态
		log.Printf("[SQLMap] subprocess start failed: %v (UI will show degraded status)\n", err)
		return err
	}
	status := m.GetStatus()
	log.Printf("[SQLMap] manager started (PID=%d, port=%d, python=%s, version=%s)\n",
		status.PID, status.Port, status.Python, status.Version)
	return nil
}

// ShutdownSqlMap 关闭 sqlmapapi 子进程
func ShutdownSqlMap(m *Manager) {
	if m == nil {
		return
	}
	if err := m.Stop(); err != nil {
		log.Printf("[SQLMap] subprocess stop error: %v\n", err)
		return
	}
	log.Println("[SQLMap] manager stopped")
}

// EnsureRunning 确保子进程存活，否则尝试重启
// 由调用方按需触发（例如每次 /api/sqlmap/proxy/* 请求前可选调用）
func EnsureRunning(m *Manager) bool {
	if m == nil {
		return false
	}
	if m.IsRunning() {
		return true
	}
	if err := m.Start(); err != nil {
		log.Printf("[SQLMap] auto-restart failed: %v\n", err)
		return false
	}
	return true
}
