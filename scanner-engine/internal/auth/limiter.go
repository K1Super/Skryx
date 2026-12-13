package auth

import (
	"sync"
	"time"
)

// attemptLimiter 在进程内记录登录失败次数。单管理员部署下无需持久化，
// 重启引擎即清空计数，避免把可被外部触发的状态写入数据库。
type attemptLimiter struct {
	mu      sync.Mutex
	states  map[string]*attemptState
	max     int
	window  time.Duration
	lockout time.Duration
	now     func() time.Time
}

type attemptState struct {
	failures  []time.Time
	lockedTo  time.Time
	touchedAt time.Time
}

func newAttemptLimiter(max int, window, lockout time.Duration) *attemptLimiter {
	return &attemptLimiter{
		states:  make(map[string]*attemptState),
		max:     max,
		window:  window,
		lockout: lockout,
		now:     time.Now,
	}
}

// RetryAfter 返回该标识仍被锁定的剩余时长；未锁定时返回 0。
func (l *attemptLimiter) RetryAfter(key string) time.Duration {
	if key == "" || l.max <= 0 {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	state, ok := l.states[key]
	if !ok {
		return 0
	}
	now := l.now()
	if now.Before(state.lockedTo) {
		return state.lockedTo.Sub(now)
	}
	return 0
}

// Fail 记录一次失败；达到阈值后在窗口内锁定该标识。
func (l *attemptLimiter) Fail(key string) {
	if key == "" || l.max <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.pruneLocked(now)

	state, ok := l.states[key]
	if !ok {
		state = &attemptState{}
		l.states[key] = state
	}
	state.touchedAt = now

	recent := state.failures[:0]
	for _, at := range state.failures {
		if now.Sub(at) <= l.window {
			recent = append(recent, at)
		}
	}
	state.failures = append(recent, now)
	if len(state.failures) >= l.max {
		state.lockedTo = now.Add(l.lockout)
		state.failures = nil
	}
}

// Reset 在登录成功后清除该标识的失败记录。
func (l *attemptLimiter) Reset(key string) {
	if key == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.states, key)
}

// pruneLocked 清理已过窗口且未处于锁定期的记录，避免长期运行后无界增长。
func (l *attemptLimiter) pruneLocked(now time.Time) {
	if len(l.states) < 256 {
		return
	}
	for key, state := range l.states {
		if now.Before(state.lockedTo) {
			continue
		}
		if now.Sub(state.touchedAt) > l.window+l.lockout {
			delete(l.states, key)
		}
	}
}
