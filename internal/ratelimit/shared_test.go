package ratelimit

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Many goroutines sharing one limiter must together stay at the cap.
func TestLimiterSharedAggregateRate(t *testing.T) {
	for _, workers := range []int{1, 4, 16} {
		t.Run(fmt.Sprintf("workers=%d", workers), func(t *testing.T) {
			const rate = 4 << 20 // 4 MiB/s
			l := NewLimiter(rate, SendBurst(rate))
			ctx := context.Background()
			var total atomic.Int64
			const target = 6 << 20 // 1.5 s of traffic
			const chunk = 64 << 10
			start := time.Now()
			var wg sync.WaitGroup
			for i := 0; i < workers; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for total.Add(chunk) <= target {
						if err := l.Wait(ctx, chunk); err != nil {
							t.Error(err)
							return
						}
					}
				}()
			}
			wg.Wait()
			elapsed := time.Since(start).Seconds()
			// Bucket starts full: the first burst is free.
			want := float64(target-SendBurst(rate)) / rate
			if elapsed < want*0.9 || elapsed > want*1.15 {
				t.Fatalf("workers=%d: %.3fs for %d bytes, want ~%.3fs", workers, elapsed, target, want)
			}
		})
	}
}

// A request larger than the burst is not split into racing chunks: it
// reserves its bytes at once and waits n/rate.
func TestLimiterLargeRequestReserves(t *testing.T) {
	l := NewLimiter(1<<20, 16<<10)
	ctx := context.Background()
	_ = l.Wait(ctx, 16<<10) // drain
	start := time.Now()
	if err := l.Wait(ctx, 256<<10); err != nil {
		t.Fatal(err)
	}
	got := time.Since(start)
	if got < 220*time.Millisecond || got > 330*time.Millisecond {
		t.Fatalf("256 KiB at 1 MiB/s took %v, want ~250ms", got)
	}
}

// A cancelled wait returns its reservation, so a later caller is not
// charged for bytes that were never sent.
func TestLimiterCancelRefunds(t *testing.T) {
	l := NewLimiter(1<<20, 64<<10)
	_ = l.Wait(context.Background(), 64<<10) // drain
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := l.Wait(ctx, 10<<20); err != context.DeadlineExceeded {
		t.Fatalf("err = %v", err)
	}
	start := time.Now()
	if err := l.Wait(context.Background(), 32<<10); err != nil {
		t.Fatal(err)
	}
	// Without the refund this would wait ~10 s.
	if got := time.Since(start); got > 100*time.Millisecond {
		t.Fatalf("wait after cancel took %v", got)
	}
}

func TestLimiterCancelledContextNoWait(t *testing.T) {
	l := NewLimiter(1000, 1000)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.Wait(ctx, 10); err != context.Canceled {
		t.Fatalf("err = %v", err)
	}
}

func TestSendBurst(t *testing.T) {
	cases := map[int64]int64{
		1000:      16 << 10,
		1 << 20:   (1 << 20) / 20,
		100 << 20: 1 << 20,
	}
	for rate, want := range cases {
		if got := SendBurst(rate); got != want {
			t.Errorf("SendBurst(%d) = %d, want %d", rate, got, want)
		}
	}
}
