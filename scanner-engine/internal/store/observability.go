package store

import (
	"context"

	"skryx/scanner/models"
)

// ControlPlaneSnapshot 汇总控制面关键计数；单条 SQL 完成，抓取频率低。
func (s *Store) ControlPlaneSnapshot(ctx context.Context) (*models.ControlPlaneSnapshot, error) {
	snapshot := &models.ControlPlaneSnapshot{}
	if err := s.pool.QueryRow(ctx,
		`SELECT
			(SELECT count(*) FROM scanner.scan_tasks WHERE status IN ('pending', 'running')),
			(SELECT count(*) FROM scanner.scan_results),
			(SELECT COALESCE(sum(size_bytes), 0) FROM scanner.evidence_blobs),
			(SELECT count(*) FROM scanner.oast_interactions),
			(SELECT count(*) FROM river_job WHERE state = 'available' AND scheduled_at <= now())`).
		Scan(&snapshot.RunningTasks, &snapshot.Findings, &snapshot.EvidenceBytes,
			&snapshot.OASTInteractions, &snapshot.QueueBacklog); err != nil {
		return nil, err
	}
	stat := s.pool.Stat()
	snapshot.PoolTotal = stat.TotalConns()
	snapshot.PoolIdle = stat.IdleConns()
	snapshot.PoolAcquired = stat.AcquiredConns()
	snapshot.PoolEmptyAcquire = stat.EmptyAcquireCount()
	return snapshot, nil
}
