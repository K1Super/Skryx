package app

import (
	"context"
	"errors"
	"os"

	"go.uber.org/zap"

	"skryx/scanner/internal/health"
	"skryx/scanner/internal/store"
	tplindex "skryx/scanner/internal/templates"
)

// newHealthChecker 组装就绪检查：数据库、River 队列表、外部二进制与模板索引。
func newHealthChecker(st *store.Store, index *tplindex.Index, nucleiPath, katanaPath string) *health.Checker {
	return health.New(
		health.Check{Name: "postgres", Fn: st.Ping},
		health.Check{Name: "river", Fn: st.RiverReady},
		health.Check{Name: "nuclei", Fn: fileReadyCheck("nuclei", nucleiPath)},
		health.Check{Name: "katana", Fn: fileReadyCheck("katana", katanaPath)},
		health.Check{Name: "templates", Fn: func(context.Context) error {
			if index.Count() == 0 {
				return errors.New("模板索引为空")
			}
			return nil
		}},
	)
}

func fileReadyCheck(name, path string) func(context.Context) error {
	return func(context.Context) error {
		info, err := os.Stat(path)
		if err != nil {
			// 未认证的健康探针只返回聚合状态，具体路径写入启动日志。
			return errors.New(name + " 不可用")
		}
		if info.IsDir() || info.Size() == 0 {
			return errors.New(name + " 路径无效")
		}
		return nil
	}
}

// Health 返回当前就绪报告。
// 未认证探针不暴露内部错误细节：明细写入调试日志，响应只保留聚合状态。
func (a *App) Health(ctx context.Context) health.Report {
	report := a.checker.Run(ctx)
	for name, result := range report.Checks {
		if result.OK {
			continue
		}
		a.log.Debug("健康检查未通过", zap.String("check", name), zap.String("detail", result.Detail))
		result.Detail = "check failed"
		report.Checks[name] = result
	}
	return report
}
