// Package adaptive provides dynamic chunk sizing and transfer metrics for optimizing file transfers.
// It monitors transfer speed and error rates to automatically adjust chunk sizes within configured bounds.
package adaptive

import (
	"sync"
	"time"
)

const (
	MinChunkSize     = 1 * 1024 * 1024   // 1 MB minimum
	MaxChunkSize     = 256 * 1024 * 1024 // 256 MB maximum
	DefaultChunkSize = 64 * 1024 * 1024  // 64 MB default
)

// ChunkSizer dynamically adjusts chunk size based on transfer conditions
type ChunkSizer struct {
	mu          sync.RWMutex
	currentSize int64
	initialSize int64
	minSize     int64
	maxSize     int64

	// Metrics
	successCount int
	errorCount   int
	avgSpeed     float64 // bytes per second
	lastAdjust   time.Time
}

// NewChunkSizer creates an adaptive chunk sizer
func NewChunkSizer(initialSize, minSize, maxSize int64) *ChunkSizer {
	if initialSize <= 0 {
		initialSize = DefaultChunkSize
	}
	if minSize <= 0 {
		minSize = MinChunkSize
	}
	if maxSize <= 0 {
		maxSize = MaxChunkSize
	}
	if initialSize < minSize {
		initialSize = minSize
	}
	if initialSize > maxSize {
		initialSize = maxSize
	}

	return &ChunkSizer{
		currentSize: initialSize,
		initialSize: initialSize,
		minSize:     minSize,
		maxSize:     maxSize,
		lastAdjust:  time.Now(),
	}
}

// ChunkSize returns the current recommended chunk size
func (c *ChunkSizer) ChunkSize() int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.currentSize
}

// RecordSuccess records a successful chunk transfer with timing
func (c *ChunkSizer) RecordSuccess(chunkSize int64, duration time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.successCount++

	// Calculate speed for this transfer
	if duration > 0 {
		speed := float64(chunkSize) / duration.Seconds()
		// Exponential moving average for speed
		if c.avgSpeed == 0 {
			c.avgSpeed = speed
		} else {
			c.avgSpeed = c.avgSpeed*0.7 + speed*0.3
		}
	}

	c.adjustLocked()
}

// RecordError records a failed chunk transfer
func (c *ChunkSizer) RecordError(chunkSize int64) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.errorCount++
	c.adjustLocked()
}

// adjustLocked recalculates optimal chunk size based on metrics
// Must be called with lock held
// Strategy:
//   - High error rate: decrease chunk size (fewer bytes to retry)
//   - Low error rate + good speed: increase chunk size (less overhead)
//   - Adjust by 25% increments, bounded by min/max
func (c *ChunkSizer) adjustLocked() {
	totalCount := c.successCount + c.errorCount
	if totalCount < 5 {
		// Not enough data to make adjustments
		return
	}

	// Don't adjust too frequently
	if time.Since(c.lastAdjust) < 100*time.Millisecond {
		return
	}

	errorRate := float64(c.errorCount) / float64(totalCount)

	var newSize int64

	if errorRate > 0.2 {
		// High error rate (>20%): decrease chunk size by 25%
		newSize = c.currentSize * 3 / 4
	} else if errorRate < 0.05 && c.successCount >= 10 {
		// Low error rate (<5%) and sufficient successes: increase chunk size by 25%
		newSize = c.currentSize * 5 / 4
	} else {
		// No change needed
		return
	}

	// Enforce bounds
	if newSize < c.minSize {
		newSize = c.minSize
	}
	if newSize > c.maxSize {
		newSize = c.maxSize
	}

	if newSize != c.currentSize {
		c.currentSize = newSize
		c.lastAdjust = time.Now()
	}
}

// adjust is the exported version for testing; calls adjustLocked with proper locking
func (c *ChunkSizer) adjust() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.adjustLocked()
}

// Stats contains current chunk sizer statistics
type Stats struct {
	CurrentChunkSize int64
	SuccessCount     int
	ErrorCount       int
	ErrorRate        float64
	AvgSpeed         float64
}

// Stats returns current statistics
func (c *ChunkSizer) Stats() Stats {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var errorRate float64
	total := c.successCount + c.errorCount
	if total > 0 {
		errorRate = float64(c.errorCount) / float64(total)
	}

	return Stats{
		CurrentChunkSize: c.currentSize,
		SuccessCount:     c.successCount,
		ErrorCount:       c.errorCount,
		ErrorRate:        errorRate,
		AvgSpeed:         c.avgSpeed,
	}
}

// Reset clears metrics and returns to initial size
func (c *ChunkSizer) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.currentSize = c.initialSize
	c.successCount = 0
	c.errorCount = 0
	c.avgSpeed = 0
	c.lastAdjust = time.Now()
}
