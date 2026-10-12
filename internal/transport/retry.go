// internal/transport/retry.go
package transport

import (
	crypto_rand "crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	"time"
)

// SECURITY: Hard ceiling on retries even when MaxAttempts=0 (M14 — MEDIUM).
const absoluteMaxRetries = 100

// SECURITY: Use crypto/rand instead of math/rand for jitter (L1 — LOW).
func cryptoRandFloat64() float64 {
	var buf [8]byte
	crypto_rand.Read(buf[:])
	return float64(binary.LittleEndian.Uint64(buf[:])>>11) / (1 << 53)
}

// RetryConfig controls retry behavior
type RetryConfig struct {
	MaxAttempts int           // 0 = unlimited
	BaseDelay   time.Duration // initial delay (default 1s)
	MaxDelay    time.Duration // cap on delay (default 60s)
}

// permanentError wraps an error that should not be retried
type permanentError struct {
	err error
}

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

// PermanentError wraps an error to signal that retrying would be pointless
// (e.g., authentication failure, invalid config).
func PermanentError(err error) error {
	return &permanentError{err: err}
}

// Retry executes fn with exponential backoff and jitter.
// MaxAttempts=0 means unlimited retries.
// If fn returns a PermanentError, retrying stops immediately.
func Retry(cfg RetryConfig, fn func() error) error {
	if cfg.BaseDelay == 0 {
		cfg.BaseDelay = time.Second
	}
	if cfg.MaxDelay == 0 {
		cfg.MaxDelay = 60 * time.Second
	}

	var lastErr error
	attempt := 0

	for {
		attempt++
		lastErr = fn()
		if lastErr == nil {
			return nil
		}

		// Check for permanent error
		if _, ok := lastErr.(*permanentError); ok {
			return lastErr
		}

		// Check attempt limit
		if cfg.MaxAttempts > 0 && attempt >= cfg.MaxAttempts {
			return fmt.Errorf("exhausted %d retries: %w", cfg.MaxAttempts, lastErr)
		}
		if attempt >= absoluteMaxRetries {
			return fmt.Errorf("exhausted absolute retry limit (%d): %w", absoluteMaxRetries, lastErr)
		}

		// Sleep with backoff + jitter
		delay := cfg.delay(attempt)
		time.Sleep(delay)
	}
}

// delay computes the backoff duration for the given attempt number.
func (cfg RetryConfig) delay(attempt int) time.Duration {
	// Exponential: base * 2^(attempt-1), capped to avoid overflow
	exp := math.Pow(2, float64(attempt-1))
	delayF := float64(cfg.BaseDelay) * exp

	// Cap at MaxDelay (check before converting to Duration to avoid overflow)
	maxF := float64(cfg.MaxDelay)
	if delayF > maxF || math.IsInf(delayF, 0) || math.IsNaN(delayF) {
		delayF = maxF
	}

	delay := time.Duration(delayF)

	// Add jitter: -25% to 0% (never exceed MaxDelay)
	jitter := time.Duration(cryptoRandFloat64() * 0.25 * float64(delay))
	delay -= jitter

	if delay < 0 {
		delay = cfg.BaseDelay
	}

	return delay
}
