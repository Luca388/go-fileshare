package security

import (
	"sync"
	"time"
)

// EgressTracker enforces a global daily outbound bandwidth cap (UTC day window)
// to protect cloud deployments from unexpected egress billing spikes.
type EgressTracker struct {
	mu         sync.Mutex
	dailyLimit int64
	dayKey     string
	usedBytes  int64
	nowFn      func() time.Time
}

// NewEgressTracker creates a daily outbound byte cap tracker.
// If dailyLimit <= 0, no limit is enforced.
func NewEgressTracker(dailyLimit int64) *EgressTracker {
	now := time.Now().UTC()
	return &EgressTracker{
		dailyLimit: dailyLimit,
		dayKey:     now.Format("2006-01-02"),
		nowFn:      func() time.Time { return time.Now().UTC() },
	}
}

// Reserve attempts to allocate n outbound bytes from today's quota.
// Returns false if serving n bytes would exceed the daily cap.
func (e *EgressTracker) Reserve(n int64) bool {
	if e.dailyLimit <= 0 || n <= 0 {
		return true
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	e.rolloverLocked()
	if e.usedBytes+n > e.dailyLimit {
		return false
	}
	e.usedBytes += n
	return true
}

// Release returns reserved bytes if a download could not be started.
func (e *EgressTracker) Release(n int64) {
	if e.dailyLimit <= 0 || n <= 0 {
		return
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	e.rolloverLocked()
	e.usedBytes -= n
	if e.usedBytes < 0 {
		e.usedBytes = 0
	}
}

// Stats returns today's used bytes and configured daily limit.
func (e *EgressTracker) Stats() (used int64, limit int64) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.rolloverLocked()
	return e.usedBytes, e.dailyLimit
}

func (e *EgressTracker) rolloverLocked() {
	today := e.nowFn().Format("2006-01-02")
	if today != e.dayKey {
		e.dayKey = today
		e.usedBytes = 0
	}
}
