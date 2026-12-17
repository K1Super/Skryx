// Package execproc 统一管理一次性外部进程：启动、逐行读取、提前终止与回收。
//
// 调用外部引擎（katana、nuclei）时必须经过本包，避免各处重复实现管道管理。
// 核心约束：任何提前结束分支都必须先终止子进程再排空 stdout，否则写满管道会让
// Wait 永久阻塞，任务会一直占用 worker。
package execproc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

const (
	// DefaultMaxLineBytes 单行默认上限，防止超长输出撑爆内存。
	DefaultMaxLineBytes = 1 << 20
	defaultStderrLimit  = 8 << 10
	stderrLineMaxBytes  = 64 << 10
	killDrainTimeout    = 5 * time.Second
)

// Spec 描述一次外部进程调用。
type Spec struct {
	Name string
	Path string
	Args []string
	Dir  string
	Env  []string
}

// Options 控制输出读取上限。
type Options struct {
	MaxLineBytes int
	StderrLimit  int
}

// Outcome 描述进程执行结果；Killed 表示因回调停止或 ctx 取消被主动终止。
type Outcome struct {
	Killed   bool
	ExitCode int
	Stderr   string
}

// LineHandler 处理 stdout 的一行。返回 stop=true 表示调用方已获得足够数据，
// 本包会终止进程并返回成功；返回 error 表示调用方解析失败。
type LineHandler func(line []byte) (stop bool, err error)

// Run 启动进程并按行回调 stdout，直到 EOF、回调停止或 ctx 取消。
func Run(ctx context.Context, spec Spec, opts Options, handle LineHandler) (Outcome, error) {
	var outcome Outcome
	if opts.MaxLineBytes <= 0 {
		opts.MaxLineBytes = DefaultMaxLineBytes
	}
	if opts.StderrLimit <= 0 {
		opts.StderrLimit = defaultStderrLimit
	}

	cmd := exec.CommandContext(ctx, spec.Path, spec.Args...)
	cmd.Dir = spec.Dir
	if spec.Env != nil {
		cmd.Env = spec.Env
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return outcome, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return outcome, err
	}
	if err := cmd.Start(); err != nil {
		return outcome, fmt.Errorf("启动 %s 失败: %w", spec.Name, err)
	}

	stderrDone := make(chan string, 1)
	go func() {
		var buf strings.Builder
		scanner := bufio.NewScanner(stderr)
		scanner.Buffer(make([]byte, 0, 4*1024), stderrLineMaxBytes)
		for scanner.Scan() {
			if buf.Len() >= opts.StderrLimit {
				continue
			}
			buf.WriteString(scanner.Text())
			buf.WriteString("\n")
		}
		stderrDone <- buf.String()
	}()

	stopRequested := false
	var handlerErr error
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), opts.MaxLineBytes)
	for scanner.Scan() {
		stop, err := handle(scanner.Bytes())
		if err != nil {
			handlerErr = err
			stopRequested = true
			break
		}
		if stop {
			stopRequested = true
			break
		}
	}
	if err := scanner.Err(); err != nil && handlerErr == nil && ctx.Err() == nil {
		handlerErr = fmt.Errorf("读取 %s 输出失败: %w", spec.Name, err)
		stopRequested = true
	}

	if stopRequested {
		// 先终止子进程，再排空管道，保证 Wait 一定能返回。
		_ = cmd.Process.Kill()
		drainDone := make(chan struct{})
		go func() {
			_, _ = io.Copy(io.Discard, stdout)
			close(drainDone)
		}()
		select {
		case <-drainDone:
		case <-time.After(killDrainTimeout):
		}
	}

	waitErr := cmd.Wait()
	outcome.Stderr = <-stderrDone
	outcome.Killed = stopRequested
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			outcome.ExitCode = exitErr.ExitCode()
		}
	}

	if ctx.Err() != nil {
		return outcome, ctx.Err()
	}
	if handlerErr != nil {
		return outcome, handlerErr
	}
	if outcome.Killed {
		return outcome, nil
	}
	if waitErr != nil {
		if stderr := strings.TrimSpace(outcome.Stderr); stderr != "" {
			return outcome, fmt.Errorf("%s 执行失败: %w: %s", spec.Name, waitErr, stderr)
		}
		return outcome, fmt.Errorf("%s 执行失败: %w", spec.Name, waitErr)
	}
	return outcome, nil
}
