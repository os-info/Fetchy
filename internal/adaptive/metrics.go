package adaptive

import (
	"sync"
	"time"
)

const defaultWindowSize = 100

// Metrics tracks transfer performance
type Metrics struct {
	mu sync.RWMutex

	StartTime      time.Time
	BytesSent      int64
	BytesReceived  int64
	ChunksSent     int
	ChunksReceived int
	Errors         int

	// Rolling window for speed calculation
	samples    []speedSample
	windowSize int
}

type speedSample struct {
	bytes    int64
	duration time.Duration
	time     time.Time
}

// NewMetrics creates a new Metrics tracker
func NewMetrics() *Metrics {
	return &Metrics{
		StartTime:  time.Now(),
		samples:    make([]speedSample, 0, defaultWindowSize),
		windowSize: defaultWindowSize,
	}
}

// RecordSend records bytes sent
func (m *Metrics) RecordSend(bytes int64, duration time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.BytesSent += bytes
	m.ChunksSent++

	m.addSample(bytes, duration)
}

// RecordReceive records bytes received
func (m *Metrics) RecordReceive(bytes int64, duration time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.BytesReceived += bytes
	m.ChunksReceived++

	m.addSample(bytes, duration)
}

// addSample adds a speed sample to the rolling window
// Must be called with lock held
func (m *Metrics) addSample(bytes int64, duration time.Duration) {
	sample := speedSample{
		bytes:    bytes,
		duration: duration,
		time:     time.Now(),
	}

	if len(m.samples) >= m.windowSize {
		// Remove oldest sample
		m.samples = m.samples[1:]
	}
	m.samples = append(m.samples, sample)
}

// RecordError increments error count
func (m *Metrics) RecordError() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Errors++
}

// Speed returns current transfer speed (rolling average) in bytes per second
func (m *Metrics) Speed() float64 {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if len(m.samples) == 0 {
		return 0
	}

	// Only consider samples from the last 10 seconds for more accurate current speed
	cutoff := time.Now().Add(-10 * time.Second)

	var totalBytes int64
	var totalDuration time.Duration

	for _, s := range m.samples {
		if s.time.After(cutoff) {
			totalBytes += s.bytes
			totalDuration += s.duration
		}
	}

	if totalDuration == 0 {
		// Fall back to all samples if none are recent
		for _, s := range m.samples {
			totalBytes += s.bytes
			totalDuration += s.duration
		}
	}

	if totalDuration == 0 {
		return 0
	}

	return float64(totalBytes) / totalDuration.Seconds()
}

// Summary contains a summary of all metrics
type Summary struct {
	Duration      time.Duration
	BytesSent     int64
	BytesReceived int64
	AvgSpeed      float64
	ErrorRate     float64
}

// Summary returns a summary of all metrics
func (m *Metrics) Summary() Summary {
	m.mu.RLock()
	defer m.mu.RUnlock()

	duration := time.Since(m.StartTime)
	totalBytes := m.BytesSent + m.BytesReceived
	totalChunks := m.ChunksSent + m.ChunksReceived

	var avgSpeed float64
	if duration > 0 {
		avgSpeed = float64(totalBytes) / duration.Seconds()
	}

	var errorRate float64
	if totalChunks > 0 {
		errorRate = float64(m.Errors) / float64(totalChunks+m.Errors)
	}

	return Summary{
		Duration:      duration,
		BytesSent:     m.BytesSent,
		BytesReceived: m.BytesReceived,
		AvgSpeed:      avgSpeed,
		ErrorRate:     errorRate,
	}
}

// Reset clears all metrics and restarts the timer
func (m *Metrics) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.StartTime = time.Now()
	m.BytesSent = 0
	m.BytesReceived = 0
	m.ChunksSent = 0
	m.ChunksReceived = 0
	m.Errors = 0
	m.samples = make([]speedSample, 0, m.windowSize)
}
