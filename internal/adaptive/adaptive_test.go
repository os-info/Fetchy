package adaptive

import (
	"sync"
	"testing"
	"time"
)

func TestNewChunkSizer(t *testing.T) {
	t.Run("default values", func(t *testing.T) {
		cs := NewChunkSizer(0, 0, 0)
		if cs.ChunkSize() != DefaultChunkSize {
			t.Errorf("expected default chunk size %d, got %d", DefaultChunkSize, cs.ChunkSize())
		}
	})

	t.Run("custom values", func(t *testing.T) {
		cs := NewChunkSizer(32*1024*1024, 8*1024*1024, 128*1024*1024)
		if cs.ChunkSize() != 32*1024*1024 {
			t.Errorf("expected chunk size 32MB, got %d", cs.ChunkSize())
		}
	})

	t.Run("initial below min clamped to min", func(t *testing.T) {
		cs := NewChunkSizer(512*1024, 1*1024*1024, 128*1024*1024)
		if cs.ChunkSize() != 1*1024*1024 {
			t.Errorf("expected chunk size clamped to min 1MB, got %d", cs.ChunkSize())
		}
	})

	t.Run("initial above max clamped to max", func(t *testing.T) {
		cs := NewChunkSizer(512*1024*1024, 1*1024*1024, 128*1024*1024)
		if cs.ChunkSize() != 128*1024*1024 {
			t.Errorf("expected chunk size clamped to max 128MB, got %d", cs.ChunkSize())
		}
	})
}

func TestChunkSizerIncreaseOnSuccess(t *testing.T) {
	// Start with a small size so we can observe increases
	cs := NewChunkSizer(10*1024*1024, 1*1024*1024, 256*1024*1024)
	initialSize := cs.ChunkSize()

	// Record enough successes to trigger adjustment (need >=10 successes with <5% error rate)
	// First batch: build up count
	for i := 0; i < 10; i++ {
		cs.RecordSuccess(initialSize, 100*time.Millisecond)
	}

	// Wait for adjustment throttle and record one more to trigger
	time.Sleep(110 * time.Millisecond)
	cs.RecordSuccess(initialSize, 100*time.Millisecond)

	newSize := cs.ChunkSize()
	if newSize <= initialSize {
		t.Errorf("expected chunk size to increase after successes, was %d, now %d", initialSize, newSize)
	}
}

func TestChunkSizerDecreaseOnErrors(t *testing.T) {
	cs := NewChunkSizer(64*1024*1024, 1*1024*1024, 256*1024*1024)
	initialSize := cs.ChunkSize()

	// Record errors to get >20% error rate (need >=5 total events)
	// 3 errors + 2 successes = 60% error rate
	cs.RecordError(initialSize)
	cs.RecordError(initialSize)
	cs.RecordError(initialSize)
	cs.RecordSuccess(initialSize, 100*time.Millisecond)
	cs.RecordSuccess(initialSize, 100*time.Millisecond)

	// Wait for adjustment throttle and record one more to trigger
	time.Sleep(110 * time.Millisecond)
	cs.RecordError(initialSize)

	newSize := cs.ChunkSize()
	if newSize >= initialSize {
		t.Errorf("expected chunk size to decrease after errors, was %d, now %d", initialSize, newSize)
	}
}

func TestChunkSizerBoundsEnforcement(t *testing.T) {
	t.Run("cannot go below min", func(t *testing.T) {
		minSize := int64(4 * 1024 * 1024)
		cs := NewChunkSizer(minSize, minSize, 256*1024*1024)

		// Try to force decrease with errors
		for i := 0; i < 100; i++ {
			cs.RecordError(minSize)
			time.Sleep(1 * time.Millisecond)
		}

		if cs.ChunkSize() < minSize {
			t.Errorf("chunk size went below min: %d < %d", cs.ChunkSize(), minSize)
		}
	})

	t.Run("cannot go above max", func(t *testing.T) {
		maxSize := int64(32 * 1024 * 1024)
		cs := NewChunkSizer(maxSize, 1*1024*1024, maxSize)

		// Try to force increase with successes
		for i := 0; i < 100; i++ {
			cs.RecordSuccess(maxSize, 10*time.Millisecond)
			time.Sleep(1 * time.Millisecond)
		}

		if cs.ChunkSize() > maxSize {
			t.Errorf("chunk size went above max: %d > %d", cs.ChunkSize(), maxSize)
		}
	})
}

func TestChunkSizerSpeedCalculation(t *testing.T) {
	cs := NewChunkSizer(64*1024*1024, 1*1024*1024, 256*1024*1024)

	// Transfer 64MB in 1 second = 64 MB/s
	cs.RecordSuccess(64*1024*1024, 1*time.Second)

	stats := cs.Stats()
	if stats.AvgSpeed == 0 {
		t.Error("expected non-zero average speed")
	}

	// Speed should be approximately 64 MB/s
	expectedSpeed := float64(64 * 1024 * 1024)
	if stats.AvgSpeed < expectedSpeed*0.9 || stats.AvgSpeed > expectedSpeed*1.1 {
		t.Errorf("expected speed around %f, got %f", expectedSpeed, stats.AvgSpeed)
	}
}

func TestChunkSizerStats(t *testing.T) {
	cs := NewChunkSizer(64*1024*1024, 1*1024*1024, 256*1024*1024)

	cs.RecordSuccess(64*1024*1024, 1*time.Second)
	cs.RecordSuccess(64*1024*1024, 1*time.Second)
	cs.RecordError(64 * 1024 * 1024)

	stats := cs.Stats()

	if stats.SuccessCount != 2 {
		t.Errorf("expected 2 successes, got %d", stats.SuccessCount)
	}
	if stats.ErrorCount != 1 {
		t.Errorf("expected 1 error, got %d", stats.ErrorCount)
	}

	expectedErrorRate := 1.0 / 3.0
	if stats.ErrorRate < expectedErrorRate*0.99 || stats.ErrorRate > expectedErrorRate*1.01 {
		t.Errorf("expected error rate %f, got %f", expectedErrorRate, stats.ErrorRate)
	}
}

func TestChunkSizerReset(t *testing.T) {
	cs := NewChunkSizer(64*1024*1024, 1*1024*1024, 256*1024*1024)

	// Record some activity
	for i := 0; i < 20; i++ {
		cs.RecordSuccess(64*1024*1024, 100*time.Millisecond)
		time.Sleep(1 * time.Millisecond)
	}

	// Reset
	cs.Reset()

	stats := cs.Stats()
	if stats.SuccessCount != 0 {
		t.Errorf("expected 0 successes after reset, got %d", stats.SuccessCount)
	}
	if stats.ErrorCount != 0 {
		t.Errorf("expected 0 errors after reset, got %d", stats.ErrorCount)
	}
	if stats.CurrentChunkSize != 64*1024*1024 {
		t.Errorf("expected initial chunk size after reset, got %d", stats.CurrentChunkSize)
	}
}

func TestChunkSizerConcurrentAccess(t *testing.T) {
	cs := NewChunkSizer(64*1024*1024, 1*1024*1024, 256*1024*1024)

	var wg sync.WaitGroup
	numGoroutines := 100
	iterations := 100

	wg.Add(numGoroutines)
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				if id%3 == 0 {
					cs.RecordSuccess(cs.ChunkSize(), 10*time.Millisecond)
				} else if id%3 == 1 {
					cs.RecordError(cs.ChunkSize())
				} else {
					_ = cs.Stats()
				}
			}
		}(i)
	}

	wg.Wait()

	// Just verify no panics and stats are accessible
	stats := cs.Stats()
	if stats.SuccessCount+stats.ErrorCount == 0 {
		t.Error("expected some recorded events")
	}
}

// Metrics tests

func TestNewMetrics(t *testing.T) {
	m := NewMetrics()
	if m == nil {
		t.Fatal("NewMetrics returned nil")
	}
	if m.StartTime.IsZero() {
		t.Error("StartTime should be set")
	}
}

func TestMetricsRecordSend(t *testing.T) {
	m := NewMetrics()

	m.RecordSend(1024*1024, 100*time.Millisecond)
	m.RecordSend(2*1024*1024, 200*time.Millisecond)

	if m.BytesSent != 3*1024*1024 {
		t.Errorf("expected %d bytes sent, got %d", 3*1024*1024, m.BytesSent)
	}
	if m.ChunksSent != 2 {
		t.Errorf("expected 2 chunks sent, got %d", m.ChunksSent)
	}
}

func TestMetricsRecordReceive(t *testing.T) {
	m := NewMetrics()

	m.RecordReceive(1024*1024, 100*time.Millisecond)
	m.RecordReceive(2*1024*1024, 200*time.Millisecond)

	if m.BytesReceived != 3*1024*1024 {
		t.Errorf("expected %d bytes received, got %d", 3*1024*1024, m.BytesReceived)
	}
	if m.ChunksReceived != 2 {
		t.Errorf("expected 2 chunks received, got %d", m.ChunksReceived)
	}
}

func TestMetricsRecordError(t *testing.T) {
	m := NewMetrics()

	m.RecordError()
	m.RecordError()
	m.RecordError()

	if m.Errors != 3 {
		t.Errorf("expected 3 errors, got %d", m.Errors)
	}
}

func TestMetricsSpeed(t *testing.T) {
	m := NewMetrics()

	// Transfer 10MB in 1 second = 10 MB/s
	m.RecordSend(10*1024*1024, 1*time.Second)

	speed := m.Speed()
	expectedSpeed := float64(10 * 1024 * 1024)

	// Allow 10% tolerance
	if speed < expectedSpeed*0.9 || speed > expectedSpeed*1.1 {
		t.Errorf("expected speed around %f, got %f", expectedSpeed, speed)
	}
}

func TestMetricsSpeedRollingWindow(t *testing.T) {
	m := NewMetrics()

	// Fill the window with samples
	for i := 0; i < 150; i++ {
		m.RecordSend(1024*1024, 100*time.Millisecond)
	}

	// Window should be limited to windowSize
	m.mu.RLock()
	sampleCount := len(m.samples)
	m.mu.RUnlock()

	if sampleCount > defaultWindowSize {
		t.Errorf("expected max %d samples, got %d", defaultWindowSize, sampleCount)
	}
}

func TestMetricsSummary(t *testing.T) {
	m := NewMetrics()

	m.RecordSend(10*1024*1024, 100*time.Millisecond)
	m.RecordReceive(5*1024*1024, 50*time.Millisecond)
	m.RecordError()

	summary := m.Summary()

	if summary.BytesSent != 10*1024*1024 {
		t.Errorf("expected %d bytes sent, got %d", 10*1024*1024, summary.BytesSent)
	}
	if summary.BytesReceived != 5*1024*1024 {
		t.Errorf("expected %d bytes received, got %d", 5*1024*1024, summary.BytesReceived)
	}
	if summary.Duration <= 0 {
		t.Error("expected positive duration")
	}

	// Error rate: 1 error / (2 chunks + 1 error) = 1/3
	expectedErrorRate := 1.0 / 3.0
	if summary.ErrorRate < expectedErrorRate*0.99 || summary.ErrorRate > expectedErrorRate*1.01 {
		t.Errorf("expected error rate %f, got %f", expectedErrorRate, summary.ErrorRate)
	}
}

func TestMetricsReset(t *testing.T) {
	m := NewMetrics()

	m.RecordSend(10*1024*1024, 100*time.Millisecond)
	m.RecordReceive(5*1024*1024, 50*time.Millisecond)
	m.RecordError()

	m.Reset()

	if m.BytesSent != 0 {
		t.Errorf("expected 0 bytes sent after reset, got %d", m.BytesSent)
	}
	if m.BytesReceived != 0 {
		t.Errorf("expected 0 bytes received after reset, got %d", m.BytesReceived)
	}
	if m.ChunksSent != 0 {
		t.Errorf("expected 0 chunks sent after reset, got %d", m.ChunksSent)
	}
	if m.ChunksReceived != 0 {
		t.Errorf("expected 0 chunks received after reset, got %d", m.ChunksReceived)
	}
	if m.Errors != 0 {
		t.Errorf("expected 0 errors after reset, got %d", m.Errors)
	}

	m.mu.RLock()
	sampleCount := len(m.samples)
	m.mu.RUnlock()
	if sampleCount != 0 {
		t.Errorf("expected 0 samples after reset, got %d", sampleCount)
	}
}

func TestMetricsConcurrentAccess(t *testing.T) {
	m := NewMetrics()

	var wg sync.WaitGroup
	numGoroutines := 100
	iterations := 100

	wg.Add(numGoroutines)
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				switch id % 4 {
				case 0:
					m.RecordSend(1024, 1*time.Millisecond)
				case 1:
					m.RecordReceive(1024, 1*time.Millisecond)
				case 2:
					m.RecordError()
				case 3:
					_ = m.Summary()
					_ = m.Speed()
				}
			}
		}(i)
	}

	wg.Wait()

	// Verify no panics and data is accessible
	summary := m.Summary()
	if summary.BytesSent+summary.BytesReceived == 0 {
		t.Error("expected some bytes transferred")
	}
}

func TestMetricsSpeedWithNoSamples(t *testing.T) {
	m := NewMetrics()
	speed := m.Speed()
	if speed != 0 {
		t.Errorf("expected 0 speed with no samples, got %f", speed)
	}
}

func TestMetricsSummaryWithNoData(t *testing.T) {
	m := NewMetrics()
	summary := m.Summary()

	if summary.BytesSent != 0 {
		t.Errorf("expected 0 bytes sent, got %d", summary.BytesSent)
	}
	if summary.ErrorRate != 0 {
		t.Errorf("expected 0 error rate, got %f", summary.ErrorRate)
	}
}
