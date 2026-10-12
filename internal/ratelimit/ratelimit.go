// Package ratelimit provides bandwidth limiting for file transfers using a token bucket algorithm.
package ratelimit

import (
	"context"
	"sync"
	"time"
)

// Limiter implements a token bucket rate limiter for bandwidth control.
// It allows bursting up to maxBurst bytes and refills at the specified rate.
type Limiter struct {
	mu         sync.Mutex
	rate       int64     // bytes per second (0 means unlimited)
	bucket     int64     // current tokens available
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
		bucket:     maxBurst, // Start with full bucket
		maxBurst:   maxBurst,
		lastUpdate: time.Now(),
	}
}

// Unlimited returns a limiter that doesn't limit throughput.
func Unlimited() *Limiter {
	return NewLimiter(0, 0)
}

// Wait blocks until n bytes can be consumed, respecting context cancellation.
// Returns immediately if the limiter is unlimited (rate == 0).
// For large requests exceeding maxBurst, it will wait in chunks.
func (l *Limiter) Wait(ctx context.Context, n int64) error {
	if n <= 0 {
		return nil
	}

	l.mu.Lock()
	// Check for unlimited
	if l.rate == 0 {
		l.mu.Unlock()
		return nil
	}
	l.mu.Unlock()

	// Process in chunks up to maxBurst size
	remaining := n
	for remaining > 0 {
		// Determine how much to consume this iteration
		l.mu.Lock()
		toConsume := remaining
		if toConsume > l.maxBurst {
			toConsume = l.maxBurst
		}

		// Refill bucket based on elapsed time
		now := time.Now()
		elapsed := now.Sub(l.lastUpdate)
		tokensToAdd := int64(elapsed.Seconds() * float64(l.rate))
		if tokensToAdd > 0 {
			l.bucket += tokensToAdd
			if l.bucket > l.maxBurst {
				l.bucket = l.maxBurst
			}
			l.lastUpdate = now
		}

		// Check if we have enough tokens
		if l.bucket >= toConsume {
			l.bucket -= toConsume
			remaining -= toConsume
			l.mu.Unlock()
			continue
		}

		// Calculate wait time for needed tokens
		needed := toConsume - l.bucket
		waitDuration := time.Duration(float64(needed) / float64(l.rate) * float64(time.Second))
		l.mu.Unlock()

		// Wait with context awareness
		timer := time.NewTimer(waitDuration)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
			// Continue to try consuming tokens
		}
	}

	return nil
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
	now := time.Now()
	if l.rate > 0 {
		elapsed := now.Sub(l.lastUpdate)
		tokensToAdd := int64(elapsed.Seconds() * float64(l.rate))
		if tokensToAdd > 0 {
			l.bucket += tokensToAdd
			if l.bucket > l.maxBurst {
				l.bucket = l.maxBurst
			}
		}
	}

	l.rate = bytesPerSecond
	l.lastUpdate = now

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
