package server

import (
	"fmt"
	"net/http"

	"go.uber.org/zap"
)

// handleMetrics 输出控制面 Prometheus 文本指标；serve 只监听回环。
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.metrics.Write(w)

	snapshot, err := s.app.ControlPlaneSnapshot(r.Context())
	if err != nil {
		s.log.Warn("采集控制面指标失败", zap.Error(err))
		_, _ = fmt.Fprintf(w, "# 采集控制面指标失败: %v\n", err)
	} else {
		fmt.Fprintf(w, "# HELP skryx_offense_jobs_active 运行中的扫描任务\n")
		fmt.Fprintf(w, "# TYPE skryx_offense_jobs_active gauge\n")
		fmt.Fprintf(w, "skryx_offense_jobs_active %d\n", snapshot.RunningTasks)
		fmt.Fprintf(w, "# HELP skryx_findings_total 发现总数\n")
		fmt.Fprintf(w, "# TYPE skryx_findings_total gauge\n")
		fmt.Fprintf(w, "skryx_findings_total %d\n", snapshot.Findings)
		fmt.Fprintf(w, "# HELP skryx_evidence_bytes 证据正文占用字节\n")
		fmt.Fprintf(w, "# TYPE skryx_evidence_bytes gauge\n")
		fmt.Fprintf(w, "skryx_evidence_bytes %d\n", snapshot.EvidenceBytes)
		fmt.Fprintf(w, "# HELP skryx_oast_interactions_total OAST 回调总数\n")
		fmt.Fprintf(w, "# TYPE skryx_oast_interactions_total gauge\n")
		fmt.Fprintf(w, "skryx_oast_interactions_total %d\n", snapshot.OASTInteractions)
		fmt.Fprintf(w, "# HELP skryx_queue_backlog 等待执行的队列任务\n")
		fmt.Fprintf(w, "# TYPE skryx_queue_backlog gauge\n")
		fmt.Fprintf(w, "skryx_queue_backlog %d\n", snapshot.QueueBacklog)
		fmt.Fprintf(w, "# HELP skryx_db_pool_conns 数据库连接池连接数\n")
		fmt.Fprintf(w, "# TYPE skryx_db_pool_conns gauge\n")
		fmt.Fprintf(w, "skryx_db_pool_conns{state=\"total\"} %d\n", snapshot.PoolTotal)
		fmt.Fprintf(w, "skryx_db_pool_conns{state=\"idle\"} %d\n", snapshot.PoolIdle)
		fmt.Fprintf(w, "skryx_db_pool_conns{state=\"acquired\"} %d\n", snapshot.PoolAcquired)
		fmt.Fprintf(w, "# HELP skryx_db_pool_empty_acquire_total 连接池空获取累计次数\n")
		fmt.Fprintf(w, "# TYPE skryx_db_pool_empty_acquire_total counter\n")
		fmt.Fprintf(w, "skryx_db_pool_empty_acquire_total %d\n", snapshot.PoolEmptyAcquire)
	}

	alerts := s.app.Alerts.Status()
	fmt.Fprintf(w, "# HELP skryx_alerts_firing 当前触发的告警数\n")
	fmt.Fprintf(w, "# TYPE skryx_alerts_firing gauge\n")
	fmt.Fprintf(w, "skryx_alerts_firing %d\n", len(alerts.Firing))
	fmt.Fprintf(w, "# HELP skryx_shield_reachable 防护数据面管理口是否可达\n")
	fmt.Fprintf(w, "# TYPE skryx_shield_reachable gauge\n")
	reachable := 0
	if alerts.ShieldReachable {
		reachable = 1
	}
	fmt.Fprintf(w, "skryx_shield_reachable %d\n", reachable)
}

// handleSystemMetrics 返回控制面指标 JSON 快照，供控制台展示。
func (s *Server) handleSystemMetrics(w http.ResponseWriter, r *http.Request) {
	snapshot, err := s.app.ControlPlaneSnapshot(r.Context())
	if err != nil {
		s.log.Error("查询控制面指标失败", zap.Error(err))
		writeError(w, r, http.StatusInternalServerError, "查询运行指标失败")
		return
	}
	writeJSON(w, http.StatusOK, snapshot)
}

// handleSystemAlerts 返回告警器状态与当前触发列表。
func (s *Server) handleSystemAlerts(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.app.Alerts.Status())
}
