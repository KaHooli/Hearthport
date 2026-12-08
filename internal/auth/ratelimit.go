package auth

import (
	"sync"
	"time"
)

// Limiter rate-limits failed logins per key (client IP and username are
// tracked separately), with exponential backoff once a key has failed
// FreeAttempts times in a row (§4.3).
type Limiter struct {
	FreeAttempts int
	BaseLockout  time.Duration
	MaxLockout   time.Duration
	Now          func() time.Time

	mu      sync.Mutex
	entries map[string]*limitEntry
	swept   time.Time
}

type limitEntry struct {
	failures int
	until    time.Time
	last     time.Time
}

// NewLimiter returns a limiter with the defaults: 5 free attempts, then a
// 30-second lockout doubling up to 15 minutes.
func NewLimiter() *Limiter {
	return &Limiter{FreeAttempts: 5, BaseLockout: 30 * time.Second, MaxLockout: 15 * time.Minute, Now: time.Now,
		entries: map[string]*limitEntry{}}
}

// Allow reports whether every key may attempt a login now, and if not, how
// long until it may.
func (l *Limiter) Allow(keys ...string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	var wait time.Duration
	for _, k := range keys {
		if e := l.entries[k]; e != nil && e.until.After(now) {
			wait = max(wait, e.until.Sub(now))
		}
	}
	return wait == 0, wait
}

// Fail records a failed attempt for each key.
func (l *Limiter) Fail(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	l.sweep(now)
	for _, k := range keys {
		e := l.entries[k]
		if e == nil {
			e = &limitEntry{}
			l.entries[k] = e
		}
		e.failures++
		e.last = now
		if over := e.failures - l.FreeAttempts; over >= 0 {
			d := l.BaseLockout << min(over, 20)
			e.until = now.Add(min(d, l.MaxLockout))
		}
	}
}

// Succeed clears the keys' failure history.
func (l *Limiter) Succeed(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		delete(l.entries, k)
	}
}

// sweep forgets keys that haven't failed for an hour, so memory stays bounded.
func (l *Limiter) sweep(now time.Time) {
	if now.Sub(l.swept) < time.Minute {
		return
	}
	l.swept = now
	for k, e := range l.entries {
		if now.Sub(e.last) > time.Hour && e.until.Before(now) {
			delete(l.entries, k)
		}
	}
}
