package health

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCheckerReportsStatus(t *testing.T) {
	checker := New(
		Check{Name: "ok", Fn: func(context.Context) error { return nil }},
		Check{Name: "fail", Fn: func(context.Context) error { return errors.New("boom") }},
	)
	report := checker.Run(context.Background())
	if report.Status != "degraded" {
		t.Fatalf("status = %q", report.Status)
	}
	if !report.Checks["ok"].OK {
		t.Fatalf("ok check failed")
	}
	if report.Checks["fail"].OK || report.Checks["fail"].Detail != "boom" {
		t.Fatalf("fail check = %#v", report.Checks["fail"])
	}
}

func TestCheckerTimeout(t *testing.T) {
	checker := New(Check{Name: "slow", Fn: func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}})
	checker.timeout = 10 * time.Millisecond

	report := checker.Run(context.Background())
	if report.Status != "degraded" {
		t.Fatalf("status = %q", report.Status)
	}
	if report.Checks["slow"].OK {
		t.Fatalf("slow check should fail on timeout")
	}
}

func TestCheckerAllOK(t *testing.T) {
	checker := New(Check{Name: "ok", Fn: func(context.Context) error { return nil }})
	report := checker.Run(context.Background())
	if report.Status != "ok" || !report.Checks["ok"].OK {
		t.Fatalf("report = %#v", report)
	}
}
