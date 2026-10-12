package ratelimit

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNewLimiter(t *testing.T) {
	tests := []struct {
		name           string
		bytesPerSecond int64
		maxBurst       int64
		wantRate       int64
	}{
		{
			name:           "basic limiter",
			bytesPerSecond: 1000,
			maxBurst:       0,
			wantRate:       1000,
		},
		{
			name:           "with custom burst",
			bytesPerSecond: 1000,
			maxBurst:       5000,
			wantRate:       1000,
		},
		{
			name:           "unlimited",
			bytesPerSecond: 0,
			maxBurst:       0,
			wantRate:       0,
		},
		{
			name:           "negative rate treated as zero",
			bytesPerSecond: -100,
			maxBurst:       0,
			wantRate:       0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := NewLimiter(tt.bytesPerSecond, tt.maxBurst)
			if got := l.Rate(); got != tt.wantRate {
				t.Errorf("Rate() = %d, want %d", got, tt.wantRate)
			}
		})
	}
}

func TestUnlimited(t *testing.T) {
	l := Unlimited()
	if l.Rate() != 0 {
		t.Errorf("Unlimited().Rate() = %d, want 0", l.Rate())
	}

	// Should return immediately for any size
	ctx := context.Background()
	start := time.Now()
	err := l.Wait(ctx, 1_000_000_000) // 1GB
	elapsed := time.Since(start)

	if err != nil {
		t.Errorf("Wait() error = %v", err)
	}
	if elapsed > 10*time.Millisecond {
		t.Errorf("Unlimited Wait() took %v, expected near-instant", elapsed)
	}
}

func TestLimiterRateAccuracy(t *testing.T) {
	// Test that rate limiting is accurate within 10% tolerance
	rate := int64(10000) // 10KB/s
	l := NewLimiter(rate, rate)

	// Drain initial burst
	ctx := context.Background()
	_ = l.Wait(ctx, rate)

	// Now measure time to transfer more data
	dataSize := int64(5000) // 5KB - should take ~0.5 seconds
	start := time.Now()
	err := l.Wait(ctx, dataSize)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("Wait() error = %v", err)
	}

	expectedDuration := time.Duration(float64(dataSize) / float64(rate) * float64(time.Second))
	tolerance := float64(expectedDuration) * 0.15 // 15% tolerance

	if elapsed < expectedDuration-time.Duration(tolerance) {
		t.Errorf("Transfer too fast: took %v, expected ~%v", elapsed, expectedDuration)
	}
	if elapsed > expectedDuration+time.Duration(tolerance) {
		t.Errorf("Transfer too slow: took %v, expected ~%v", elapsed, expectedDuration)
	}
}

func TestLimiterBurstCapacity(t *testing.T) {
	rate := int64(1000)     // 1KB/s
	maxBurst := int64(5000) // 5KB burst

	l := NewLimiter(rate, maxBurst)

	// Initial burst should be fast (bucket starts full)
	ctx := context.Background()
	start := time.Now()
	err := l.Wait(ctx, maxBurst)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("Wait() error = %v", err)
	}

	// Burst should complete quickly (within 100ms)
	if elapsed > 100*time.Millisecond {
		t.Errorf("Burst took %v, expected near-instant", elapsed)
	}
}

func TestLimiterContextCancellation(t *testing.T) {
	rate := int64(100) // Very slow rate
	l := NewLimiter(rate, rate)

	// Drain initial burst
	ctx := context.Background()
	_ = l.Wait(ctx, rate)

	// Create a context that cancels quickly
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	// Try to wait for a large amount - should be cancelled
	start := time.Now()
	err := l.Wait(ctx, 10000) // Would take 100 seconds at this rate
	elapsed := time.Since(start)

	if err != context.DeadlineExceeded {
		t.Errorf("Expected context.DeadlineExceeded, got %v", err)
	}

	// Should have cancelled quickly
	if elapsed > 200*time.Millisecond {
		t.Errorf("Cancellation took %v, expected ~50ms", elapsed)
	}
}

func TestLimiterDynamicRateAdjustment(t *testing.T) {
	l := NewLimiter(1000, 1000)

	if l.Rate() != 1000 {
		t.Errorf("Initial rate = %d, want 1000", l.Rate())
	}

	// Adjust rate up
	l.SetRate(5000)
	if l.Rate() != 5000 {
		t.Errorf("After SetRate(5000), rate = %d, want 5000", l.Rate())
	}

	// Adjust rate down
	l.SetRate(500)
	if l.Rate() != 500 {
		t.Errorf("After SetRate(500), rate = %d, want 500", l.Rate())
	}

	// Set to unlimited
	l.SetRate(0)
	if l.Rate() != 0 {
		t.Errorf("After SetRate(0), rate = %d, want 0 (unlimited)", l.Rate())
	}

	// Should now be unlimited
	ctx := context.Background()
	start := time.Now()
	_ = l.Wait(ctx, 1_000_000)
	elapsed := time.Since(start)

	if elapsed > 10*time.Millisecond {
		t.Errorf("Unlimited wait took %v, expected near-instant", elapsed)
	}
}

func TestLimiterConcurrency(t *testing.T) {
	rate := int64(10000) // 10KB/s
	l := NewLimiter(rate, rate)

	ctx := context.Background()
	var wg sync.WaitGroup
	errors := make(chan error, 10)

	// Run multiple goroutines competing for rate limit
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := l.Wait(ctx, 1000); err != nil {
				errors <- err
			}
		}()
	}

	wg.Wait()
	close(errors)

	for err := range errors {
		t.Errorf("Concurrent Wait() error: %v", err)
	}
}

func TestWaitN(t *testing.T) {
	l := NewLimiter(1000, 1000)
	ctx := context.Background()

	// WaitN should be an alias for Wait
	err := l.WaitN(ctx, 100)
	if err != nil {
		t.Errorf("WaitN() error = %v", err)
	}
}

func TestWaitZeroBytes(t *testing.T) {
	l := NewLimiter(100, 100)
	ctx := context.Background()

	start := time.Now()
	err := l.Wait(ctx, 0)
	elapsed := time.Since(start)

	if err != nil {
		t.Errorf("Wait(0) error = %v", err)
	}
	if elapsed > time.Millisecond {
		t.Errorf("Wait(0) took %v, expected instant", elapsed)
	}
}

// Writer tests

func TestNewWriter(t *testing.T) {
	var buf bytes.Buffer
	l := NewLimiter(1000, 1000)

	w := NewWriter(&buf, l)
	if w == nil {
		t.Fatal("NewWriter returned nil")
	}
}

func TestNewWriterContext(t *testing.T) {
	var buf bytes.Buffer
	l := NewLimiter(1000, 1000)
	ctx := context.Background()

	w := NewWriterContext(ctx, &buf, l)
	if w == nil {
		t.Fatal("NewWriterContext returned nil")
	}

	// Test with nil context - should use background
	w = NewWriterContext(nil, &buf, l)
	if w == nil {
		t.Fatal("NewWriterContext with nil context returned nil")
	}
}

func TestWriterWrite(t *testing.T) {
	var buf bytes.Buffer
	l := Unlimited()

	w := NewWriter(&buf, l)
	data := []byte("hello world")

	n, err := w.Write(data)
	if err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if n != len(data) {
		t.Errorf("Write() n = %d, want %d", n, len(data))
	}
	if buf.String() != "hello world" {
		t.Errorf("Buffer content = %q, want %q", buf.String(), "hello world")
	}
}

func TestWriterRateLimited(t *testing.T) {
	var buf bytes.Buffer
	rate := int64(1000) // 1KB/s
	l := NewLimiter(rate, rate)

	w := NewWriter(&buf, l)

	// Drain burst
	_, _ = w.Write(make([]byte, rate))

	// Now should be rate limited
	data := make([]byte, 500)
	start := time.Now()
	_, err := w.Write(data)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("Write() error = %v", err)
	}

	// Should take approximately 0.5 seconds
	expectedDuration := 500 * time.Millisecond
	tolerance := 100 * time.Millisecond

	if elapsed < expectedDuration-tolerance {
		t.Errorf("Write too fast: took %v, expected ~%v", elapsed, expectedDuration)
	}
}

func TestWriterContextCancellation(t *testing.T) {
	var buf bytes.Buffer
	l := NewLimiter(100, 100) // Very slow

	ctx, cancel := context.WithCancel(context.Background())
	w := NewWriterContext(ctx, &buf, l)

	// Drain burst
	_, _ = w.Write(make([]byte, 100))

	// Cancel context
	cancel()

	// Write should fail due to cancelled context
	_, err := w.Write(make([]byte, 1000))
	if err != context.Canceled {
		t.Errorf("Expected context.Canceled, got %v", err)
	}
}

func TestWriterEmptyWrite(t *testing.T) {
	var buf bytes.Buffer
	l := NewLimiter(100, 100)

	w := NewWriter(&buf, l)

	n, err := w.Write([]byte{})
	if err != nil {
		t.Errorf("Write([]) error = %v", err)
	}
	if n != 0 {
		t.Errorf("Write([]) n = %d, want 0", n)
	}
}

// Reader tests

func TestNewReader(t *testing.T) {
	r := strings.NewReader("hello")
	l := NewLimiter(1000, 1000)

	reader := NewReader(r, l)
	if reader == nil {
		t.Fatal("NewReader returned nil")
	}
}

func TestNewReaderContext(t *testing.T) {
	r := strings.NewReader("hello")
	l := NewLimiter(1000, 1000)
	ctx := context.Background()

	reader := NewReaderContext(ctx, r, l)
	if reader == nil {
		t.Fatal("NewReaderContext returned nil")
	}

	// Test with nil context
	reader = NewReaderContext(nil, r, l)
	if reader == nil {
		t.Fatal("NewReaderContext with nil context returned nil")
	}
}

func TestReaderRead(t *testing.T) {
	data := "hello world"
	r := strings.NewReader(data)
	l := Unlimited()

	reader := NewReader(r, l)
	buf := make([]byte, len(data))

	n, err := reader.Read(buf)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if n != len(data) {
		t.Errorf("Read() n = %d, want %d", n, len(data))
	}
	if string(buf) != data {
		t.Errorf("Read() data = %q, want %q", string(buf), data)
	}
}

func TestReaderRateLimited(t *testing.T) {
	data := make([]byte, 1500)
	r := bytes.NewReader(data)
	rate := int64(1000) // 1KB/s
	l := NewLimiter(rate, rate)

	reader := NewReader(r, l)

	// First read drains burst
	buf := make([]byte, 1000)
	_, _ = reader.Read(buf)

	// Second read should be rate limited
	start := time.Now()
	_, err := reader.Read(buf)
	elapsed := time.Since(start)

	if err != nil && err != io.EOF {
		t.Fatalf("Read() error = %v", err)
	}

	// Should take approximately 0.5 seconds for remaining 500 bytes
	if elapsed < 400*time.Millisecond {
		t.Errorf("Read too fast: took %v, expected ~500ms", elapsed)
	}
}

func TestReaderContextCancellation(t *testing.T) {
	data := make([]byte, 10000)
	r := bytes.NewReader(data)
	l := NewLimiter(100, 100) // Very slow

	ctx, cancel := context.WithCancel(context.Background())
	reader := NewReaderContext(ctx, r, l)

	// Drain burst
	buf := make([]byte, 100)
	_, _ = reader.Read(buf)

	// Cancel context
	cancel()

	// Read should fail due to cancelled context
	largeBuf := make([]byte, 1000)
	_, err := reader.Read(largeBuf)
	if err != context.Canceled {
		t.Errorf("Expected context.Canceled, got %v", err)
	}
}

func TestReaderEmptyBuffer(t *testing.T) {
	r := strings.NewReader("hello")
	l := NewLimiter(100, 100)

	reader := NewReader(r, l)

	n, err := reader.Read([]byte{})
	if err != nil {
		t.Errorf("Read([]) error = %v", err)
	}
	if n != 0 {
		t.Errorf("Read([]) n = %d, want 0", n)
	}
}

func TestReaderEOF(t *testing.T) {
	r := strings.NewReader("hi")
	l := Unlimited()

	reader := NewReader(r, l)

	buf := make([]byte, 10)
	n, err := reader.Read(buf)
	if err != nil {
		t.Fatalf("First Read() error = %v", err)
	}
	if n != 2 {
		t.Errorf("First Read() n = %d, want 2", n)
	}

	// Second read should return EOF
	n, err = reader.Read(buf)
	if err != io.EOF {
		t.Errorf("Second Read() error = %v, want io.EOF", err)
	}
	if n != 0 {
		t.Errorf("Second Read() n = %d, want 0", n)
	}
}

func TestWriterImplementsIOWriter(t *testing.T) {
	var buf bytes.Buffer
	l := Unlimited()
	w := NewWriter(&buf, l)

	// Verify Writer implements io.Writer
	var _ io.Writer = w
}

func TestReaderImplementsIOReader(t *testing.T) {
	r := strings.NewReader("hello")
	l := Unlimited()
	reader := NewReader(r, l)

	// Verify Reader implements io.Reader
	var _ io.Reader = reader
}

// Integration test: copy with rate limiting
func TestCopyWithRateLimit(t *testing.T) {
	data := make([]byte, 2000)
	for i := range data {
		data[i] = byte(i % 256)
	}

	src := bytes.NewReader(data)
	var dst bytes.Buffer

	rate := int64(10000) // 10KB/s - fast enough for test
	l := NewLimiter(rate, rate)

	reader := NewReader(src, l)

	n, err := io.Copy(&dst, reader)
	if err != nil {
		t.Fatalf("io.Copy error = %v", err)
	}
	if n != int64(len(data)) {
		t.Errorf("io.Copy n = %d, want %d", n, len(data))
	}
	if !bytes.Equal(dst.Bytes(), data) {
		t.Error("Data mismatch after copy")
	}
}
