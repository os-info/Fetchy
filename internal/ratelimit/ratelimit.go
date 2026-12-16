// Package ratelimit provides bandwidth limiting for file transfers using a token bucket algorithm.
package ratelimit

import (
	"context"
	"sync"
	"time"
)

// Limiter implements a token bucket rate limiter for bandwidth control.
// It allows bursting up to maxBurst bytes and refills at the specified rate.
//
// One Limiter may be shared by many goroutines (for example every data
// connection of a send): the cap is then on their sum. Wait reserves its
// bytes up front, so the bucket can go into debt and concurrent callers
// are served in arrival order instead of racing for each refill.
type Limiter struct {
	mu         sync.Mutex
	rate       int64     // bytes per second (0 means unlimited)
	bucket     float64   // current tokens available; negative = reserved debt
	maxBurst   int64     // max bucket size (burst capacity)
	lastUpdate time.Time // last time tokens were added
}

// NewLimiter creates a rate limiter with specified bytes/second.
// maxBurst defaults to 1 second worth of data if 0.
// If bytesPerSecond is 0, the limiter is unlimited.
func NewLimiter(bytesPerSecond int64, maxBurst int64) *Limiter {
	if bytesPerSecond < 0 {
		bytesPerSecond = 0
	}
	if maxBurst <= 0 {
		maxBurst = bytesPerSecond // Default to 1 second worth
	}
	if maxBurst <= 0 {
		maxBurst = 1 // Minimum burst of 1 byte for unlimited case
	}

	return &Limiter{
		rate:       bytesPerSecond,
		bucket:     float64(maxBurst), // Start with full bucket
		maxBurst:   maxBurst,
		lastUpdate: time.Now(),
	}
}

// Unlimited returns a limiter that doesn't limit throughput.
func Unlimited() *Limiter {
	return NewLimiter(0, 0)
}

// refillLocked adds the tokens earned since lastUpdate (fractions kept).
func (l *Limiter) refillLocked(now time.Time) {
	if l.rate > 0 {
		elapsed := now.Sub(l.lastUpdate).Seconds()
		if elapsed > 0 {
			l.bucket += elapsed * float64(l.rate)
			if l.bucket > float64(l.maxBurst) {
				l.bucket = float64(l.maxBurst)
			}
		}
	}
	l.lastUpdate = now
}

// Wait blocks until n bytes can be consumed, respecting context cancellation.
// Returns immediately if the limiter is unlimited (rate == 0).
// Requests larger than maxBurst are allowed; they wait n/rate overall.
// A cancelled wait gives its reservation back and returns ctx.Err().
func (l *Limiter) Wait(ctx context.Context, n int64) error {
	if n <= 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	l.mu.Lock()
	if l.rate == 0 {
		l.mu.Unlock()
		return nil
	}
	l.refillLocked(time.Now())
	l.bucket -= float64(n)
	var wait time.Duration
	if l.bucket < 0 {
		wait = time.Duration(-l.bucket / float64(l.rate) * float64(time.Second))
	}
	l.mu.Unlock()

	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		l.mu.Lock()
		l.refillLocked(time.Now())
		l.bucket += float64(n)
		if l.bucket > float64(l.maxBurst) {
			l.bucket = float64(l.maxBurst)
		}
		l.mu.Unlock()
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// WaitN is an alias for Wait.
func (l *Limiter) WaitN(ctx context.Context, n int64) error {
	return l.Wait(ctx, n)
}

// SetRate dynamically adjusts the rate limit.
// Setting rate to 0 makes the limiter unlimited.
func (l *Limiter) SetRate(bytesPerSecond int64) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if bytesPerSecond < 0 {
		bytesPerSecond = 0
	}

	// Refill bucket before changing rate
	l.refillLocked(time.Now())

	l.rate = bytesPerSecond

	// Update maxBurst if new rate is higher
	if bytesPerSecond > l.maxBurst && l.maxBurst > 0 {
		l.maxBurst = bytesPerSecond
	}
}

// Rate returns the current rate limit in bytes per second.
// Returns 0 if unlimited.
func (l *Limiter) Rate() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rate
}

// SendBurst returns the burst for a limiter shared by the data connections
// of one send: 50 ms of traffic, at least 16 KiB and at most 1 MiB. A small
// burst keeps the measured average close to the cap even over short
// transfers; blocks larger than the burst simply wait longer.
func SendBurst(bytesPerSecond int64) int64 {
	b := bytesPerSecond / 20
	if b < 16<<10 {
		b = 16 << 10
	}
	if b > 1<<20 {
		b = 1 << 20
	}
	return b
}
