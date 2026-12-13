package engine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"skryx/scanner/internal/report"
	"skryx/scanner/models"
)

// CreateReport 为指定任务生成不可变报告快照并持久化。
func (e *Engine) CreateReport(ctx context.Context, taskID, title string) (*models.ReportMeta, error) {
	task, err := e.store.GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	vulns, err := e.store.ListResults(ctx, taskID)
	if err != nil {
		return nil, err
	}

	title = strings.TrimSpace(title)
	if title == "" {
		name := strings.TrimSpace(task.Name)
		if name == "" {
			name = strings.TrimSpace(task.Target)
		}
		if name == "" {
			name = "扫描任务"
		}
		title = name + " 扫描报告"
	}

	snapshot := report.Build(uuid.NewString(), title, task, vulns, time.Now())
	if err := e.store.CreateReport(ctx, snapshot); err != nil {
		return nil, fmt.Errorf("保存报告失败: %w", err)
	}
	if _, err := e.store.PruneReports(ctx, e.cfg.ReportRetention); err != nil {
		e.log.Warn("清理历史报告失败", zap.Error(err))
	}
	return &models.ReportMeta{
		ID:        snapshot.ID,
		TaskID:    snapshot.TaskID,
		Title:     snapshot.Title,
		TaskName:  snapshot.TaskName,
		Target:    snapshot.Target,
		Summary:   snapshot.Summary,
		CreatedAt: snapshot.GeneratedAt,
	}, nil
}

// ListReports 分页查询历史报告。
func (e *Engine) ListReports(ctx context.Context, taskID string, page, pageSize int) (map[string]interface{}, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	reports, total, err := e.store.ListReports(ctx, taskID, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, err
	}
	if reports == nil {
		reports = []*models.ReportMeta{}
	}
	return map[string]interface{}{
		"data":     reports,
		"total":    total,
		"page":     page,
		"pageSize": pageSize,
	}, nil
}

// GetReport 读取报告完整快照，并为旧快照补齐派生统计。
func (e *Engine) GetReport(ctx context.Context, id string) (*models.ScanReport, error) {
	snapshot, err := e.store.GetReport(ctx, id)
	if err != nil {
		return nil, err
	}
	report.Normalize(snapshot)
	return snapshot, nil
}

// DeleteReport 删除报告；不存在时返回 pgx.ErrNoRows。
func (e *Engine) DeleteReport(ctx context.Context, id string) error {
	deleted, err := e.store.DeleteReport(ctx, id)
	if err != nil {
		return err
	}
	if deleted == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// ReportHTML 渲染报告 HTML。
func (e *Engine) ReportHTML(ctx context.Context, id string) ([]byte, string, error) {
	snapshot, err := e.store.GetReport(ctx, id)
	if err != nil {
		return nil, "", err
	}
	report.Normalize(snapshot)
	data, err := report.HTML(snapshot)
	if err != nil {
		return nil, "", err
	}
	return data, reportFilename(snapshot.ID, "html"), nil
}

// ReportPDF 使用本机无头浏览器渲染 PDF。
func (e *Engine) ReportPDF(ctx context.Context, id string) ([]byte, string, error) {
	snapshot, err := e.store.GetReport(ctx, id)
	if err != nil {
		return nil, "", err
	}
	report.Normalize(snapshot)
	renderCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	data, err := report.RenderPDF(renderCtx, snapshot)
	if err != nil {
		return nil, "", err
	}
	return data, reportFilename(snapshot.ID, "pdf"), nil
}

func reportFilename(id, extension string) string {
	short := strings.ReplaceAll(id, "-", "")
	if len(short) > 8 {
		short = short[:8]
	}
	if short == "" {
		short = "report"
	}
	return "skryx-report-" + short + "." + extension
}
