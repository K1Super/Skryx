package engine

import (
	"context"
	"errors"
	"fmt"
	"os"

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
			return fmt.Errorf("%s 不可用: %w", name, err)
		}
		if info.IsDir() || info.Size() == 0 {
			return fmt.Errorf("%s 路径无效", name)
		}
		return nil
	}
}

// Health 返回当前就绪报告。
func (e *Engine) Health(ctx context.Context) health.Report {
	return e.health.Run(ctx)
}
