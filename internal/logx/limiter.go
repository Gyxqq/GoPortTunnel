// Package logx provides small, bounded, rate-limited logging helpers.
package logx

import (
	"sync"
	"time"
)

// Limiter suppresses repeated messages sharing a key. Each key may be logged
// at most once per interval. The table is bounded so arbitrary remote
// addresses cannot grow memory without limit.
type Limiter struct {
	mu       sync.Mutex
	interval time.Duration
	entries  map[string]*entry
	max      int
}

type entry struct {
	last       time.Time
	suppressed int
}

// NewLimiter creates a limiter that allows one message per key per interval.
// maxEntries bounds the number of tracked keys.
func NewLimiter(interval time.Duration, maxEntries int) *Limiter {
	if interval <= 0 {
		interval = time.Second
	}
	if maxEntries <= 0 {
		maxEntries = 1024
	}
	return &Limiter{
		interval: interval,
		entries:  make(map[string]*entry),
		max:      maxEntries,
	}
}

// Allow reports whether a message for key should be logged now. The second
// return value is the number of messages suppressed for that key since the
// previous allowed message.
func (l *Limiter) Allow(key string) (bool, int) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if !ok {
		if len(l.entries) >= l.max {
			return false, 0
		}
		l.entries[key] = &entry{last: now}
		return true, 0
	}
	if now.Sub(e.last) < l.interval {
		e.suppressed++
		return false, 0
	}
	suppressed := e.suppressed
	e.last = now
	e.suppressed = 0
	return true, suppressed
}
