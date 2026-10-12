package sender

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestParallelDispatcher_DistributesWork(t *testing.T) {
	totalChunks := 100
	workers := 4
	var processed int64

	dispatcher := NewChunkDispatcher(workers)
	var wg sync.WaitGroup

	// Start workers
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range dispatcher.Work() {
				atomic.AddInt64(&processed, 1)
			}
		}()
	}

	// Send work
	for i := 0; i < totalChunks; i++ {
		dispatcher.Send(i)
	}
	dispatcher.Close()
	wg.Wait()

	if processed != int64(totalChunks) {
		t.Errorf("processed %d, want %d", processed, totalChunks)
	}
}

func TestParallelDispatcher_SingleWorker(t *testing.T) {
	// With 1 worker, should behave sequentially
	dispatcher := NewChunkDispatcher(1)
	var order []int
	var mu sync.Mutex

	done := make(chan struct{})
	go func() {
		for idx := range dispatcher.Work() {
			mu.Lock()
			order = append(order, idx)
			mu.Unlock()
		}
		close(done)
	}()

	for i := 0; i < 10; i++ {
		dispatcher.Send(i)
	}
	dispatcher.Close()
	<-done

	mu.Lock()
	if len(order) != 10 {
		t.Errorf("processed %d, want 10", len(order))
	}
	mu.Unlock()
}
