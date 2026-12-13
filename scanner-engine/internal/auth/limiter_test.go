package auth

import (
	"testing"
	"time"
)

func TestAttemptLimiterLocksAfterThreshold(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	limiter := newAttemptLimiter(3, 10*time.Minute, 15*time.Minute)
	limiter.now = func() time.Time { return now }

	if wait := limiter.RetryAfter("user:admin"); wait != 0 {
		t.Fatalf("initial retry after = %v, want 0", wait)
	}
	limiter.Fail("user:admin")
	limiter.Fail("user:admin")
	if wait := limiter.RetryAfter("user:admin"); wait != 0 {
		t.Fatalf("locked before threshold: %v", wait)
	}
	limiter.Fail("user:admin")
	if wait := limiter.RetryAfter("user:admin"); wait != 15*time.Minute {
		t.Fatalf("retry after = %v, want 15m", wait)
	}

	now = now.Add(15 * time.Minute)
	if wait := limiter.RetryAfter("user:admin"); wait != 0 {
		t.Fatalf("still locked after lockout window: %v", wait)
	}
}

func TestAttemptLimiterResetsOnSuccess(t *testing.T) {
	limiter := newAttemptLimiter(2, time.Minute, time.Minute)
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }

	limiter.Fail("ip:127.0.0.1")
	limiter.Fail("ip:127.0.0.1")
	if limiter.RetryAfter("ip:127.0.0.1") == 0 {
		t.Fatal("expected lock before reset")
	}
	limiter.Reset("ip:127.0.0.1")
	if wait := limiter.RetryAfter("ip:127.0.0.1"); wait != 0 {
		t.Fatalf("retry after reset = %v, want 0", wait)
	}
}

func TestAttemptLimiterIgnoresEmptyKey(t *testing.T) {
	limiter := newAttemptLimiter(1, time.Minute, time.Minute)
	limiter.Fail("")
	if wait := limiter.RetryAfter(""); wait != 0 {
		t.Fatalf("empty key locked: %v", wait)
	}
}
