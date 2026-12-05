package middleware

import (
	"sync"
	"time"
)

// unboundLogEvery is how often a workspace without an ACS binding is
// logged: every request from it is refused until the bind is approved.
const unboundLogEvery = 10 * time.Minute

// rateLogKeys bounds a rateLog's memory; past it the log starts afresh.
const rateLogKeys = 10_000

var unboundLog = &rateLog{every: unboundLogEvery}

// rateLog lets one line through per key per period and counts the rest.
type rateLog struct {
	every time.Duration

	mu   sync.Mutex
	keys map[string]rateEntry
}

type rateEntry struct {
	at         time.Time
	suppressed int
}

// allow reports whether key may log at now and, when it may, how many of
// its lines were suppressed since the last one.
func (r *rateLog) allow(key string, now time.Time) (bool, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, seen := r.keys[key]
	if seen && now.Sub(e.at) < r.every {
		e.suppressed++
		r.keys[key] = e
		return false, 0
	}
	if r.keys == nil || len(r.keys) >= rateLogKeys && !seen {
		r.keys = map[string]rateEntry{}
	}
	r.keys[key] = rateEntry{at: now}
	return true, e.suppressed
}
