package app

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"skryx/scanner/internal/alerting"
	"skryx/scanner/internal/config"
	"skryx/scanner/models"
)

// ControlPlaneSnapshot 返回控制面运行指标快照。
func (a *App) ControlPlaneSnapshot(ctx context.Context) (*models.ControlPlaneSnapshot, error) {
	return a.store.ControlPlaneSnapshot(ctx)
}

// alertSnapshot 汇总控制面计数与 shield 管理口状态，供告警规则评估。
func (a *App) alertSnapshot(ctx context.Context, cfg *config.Config, token string) (alerting.Snapshot, error) {
	snapshot, err := a.ControlPlaneSnapshot(ctx)
	if err != nil {
		return alerting.Snapshot{}, err
	}
	reachable, dropped, lastError := fetchShieldStatus(ctx, cfg.ShieldAdminAddr, token)
	return alerting.Snapshot{
		RunningTasks:     snapshot.RunningTasks,
		Findings:         snapshot.Findings,
		EvidenceBytes:    snapshot.EvidenceBytes,
		OASTInteractions: snapshot.OASTInteractions,
		QueueBacklog:     snapshot.QueueBacklog,
		PoolEmptyAcquire: snapshot.PoolEmptyAcquire,
		ShieldReachable:  reachable,
		ShieldDropped:    dropped,
		ShieldLastError:  lastError,
	}, nil
}

// fetchShieldStatus 读取 shield 管理口 /status；不可达时返回 false，不视为错误。
func fetchShieldStatus(ctx context.Context, adminAddr, token string) (bool, int64, string) {
	if strings.TrimSpace(token) == "" || strings.TrimSpace(adminAddr) == "" {
		return false, 0, ""
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://"+adminAddr+"/status", nil)
	if err != nil {
		return false, 0, ""
	}
	request.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	response, err := client.Do(request)
	if err != nil {
		return false, 0, ""
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return false, 0, ""
	}
	var payload struct {
		Dropped   int64  `json:"dropped_events"`
		LastError string `json:"last_error"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&payload); err != nil {
		return false, 0, ""
	}
	return true, payload.Dropped, payload.LastError
}
