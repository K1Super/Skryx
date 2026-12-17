// Package reporting 是报告领域的应用服务：快照生成、查询、渲染与保留策略。
package reporting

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

// Store 是报告领域所需的持久化能力。
type Store interface {
	GetTask(ctx context.Context, taskID string) (*models.ScanTask, error)
	ListResults(ctx context.Context, taskID string) ([]*models.Vulnerability, error)
	CreateReport(ctx context.Context, snapshot *models.ScanReport) error
	PruneReports(ctx context.Context, retention int) (int64, error)
	ListReports(ctx context.Context, taskID string, limit, offset int) ([]*models.ReportMeta, int, error)
	GetReport(ctx context.Context, id string) (*models.ScanReport, error)
	DeleteReport(ctx context.Context, id string) (int64, error)
}

// Service 负责报告生命周期。
type Service struct {
	store     Store
	retention int
	log       *zap.Logger
}

func New(st Store, retention int, log *zap.Logger) *Service {
	return &Service{store: st, retention: retention, log: log}
}

// Create 为指定任务生成不可变报告快照并持久化。
func (s *Service) Create(ctx context.Context, taskID, title string) (*models.ReportMeta, error) {
	task, err := s.store.GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	vulns, err := s.store.ListResults(ctx, taskID)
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
	if err := s.store.CreateReport(ctx, snapshot); err != nil {
		return nil, fmt.Errorf("保存报告失败: %w", err)
	}
	if _, err := s.store.PruneReports(ctx, s.retention); err != nil {
		s.log.Warn("清理历史报告失败", zap.Error(err))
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

// List 分页查询历史报告。
func (s *Service) List(ctx context.Context, taskID string, page, pageSize int) (map[string]interface{}, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	reports, total, err := s.store.ListReports(ctx, taskID, pageSize, (page-1)*pageSize)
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

// Get 读取报告完整快照，并为旧快照补齐派生统计。
func (s *Service) Get(ctx context.Context, id string) (*models.ScanReport, error) {
	snapshot, err := s.store.GetReport(ctx, id)
	if err != nil {
		return nil, err
	}
	report.Normalize(snapshot)
	return snapshot, nil
}

// Delete 删除报告；不存在时返回 pgx.ErrNoRows。
func (s *Service) Delete(ctx context.Context, id string) error {
	deleted, err := s.store.DeleteReport(ctx, id)
	if err != nil {
		return err
	}
	if deleted == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// HTML 渲染报告 HTML。
func (s *Service) HTML(ctx context.Context, id string) ([]byte, string, error) {
	snapshot, err := s.store.GetReport(ctx, id)
	if err != nil {
		return nil, "", err
	}
	report.Normalize(snapshot)
	data, err := report.HTML(snapshot)
	if err != nil {
		return nil, "", err
	}
	return data, filename(snapshot.ID, "html"), nil
}

// PDF 使用本机无头浏览器渲染 PDF。
func (s *Service) PDF(ctx context.Context, id string) ([]byte, string, error) {
	snapshot, err := s.store.GetReport(ctx, id)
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
	return data, filename(snapshot.ID, "pdf"), nil
}

func filename(id, extension string) string {
	short := strings.ReplaceAll(id, "-", "")
	if len(short) > 8 {
		short = short[:8]
	}
	if short == "" {
		short = "report"
	}
	return "skryx-report-" + short + "." + extension
}
