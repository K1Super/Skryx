package health

import (
	"context"
	"time"
)

// CheckResult 单项就绪检查结果。
type CheckResult struct {
	OK        bool   `json:"ok"`
	LatencyMs int64  `json:"latency_ms"`
	Detail    string `json:"detail,omitempty"`
}

// Report 聚合就绪报告，status 为 ok 或 degraded。
type Report struct {
	Status    string                 `json:"status"`
	CheckedAt time.Time              `json:"checked_at"`
	Checks    map[string]CheckResult `json:"checks"`
}

// Check 一项命名检查。
type Check struct {
	Name string
	Fn   func(context.Context) error
}

// Checker 按顺序执行就绪检查，每项都有独立超时。
type Checker struct {
	checks  []Check
	timeout time.Duration
}

func New(checks ...Check) *Checker {
	return &Checker{checks: checks, timeout: 3 * time.Second}
}

func (c *Checker) Run(ctx context.Context) Report {
	results := make(map[string]CheckResult, len(c.checks))
	status := "ok"
	for _, check := range c.checks {
		started := time.Now()
		checkCtx, cancel := context.WithTimeout(ctx, c.timeout)
		err := check.Fn(checkCtx)
		cancel()

		result := CheckResult{
			OK:        err == nil,
			LatencyMs: time.Since(started).Milliseconds(),
		}
		if err != nil {
			result.Detail = err.Error()
			status = "degraded"
		}
		results[check.Name] = result
	}
	return Report{Status: status, CheckedAt: time.Now(), Checks: results}
}
