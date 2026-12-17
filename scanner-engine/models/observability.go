package models

// ControlPlaneSnapshot 是控制面运行指标快照，供 JSON 接口与 Prometheus 文本输出共用。
type ControlPlaneSnapshot struct {
	RunningTasks     int   `json:"running_tasks"`
	Findings         int   `json:"findings"`
	EvidenceBytes    int64 `json:"evidence_bytes"`
	OASTInteractions int   `json:"oast_interactions"`
	QueueBacklog     int   `json:"queue_backlog"`
	PoolTotal        int32 `json:"pool_total"`
	PoolIdle         int32 `json:"pool_idle"`
	PoolAcquired     int32 `json:"pool_acquired"`
	PoolEmptyAcquire int64 `json:"pool_empty_acquire"`
}
