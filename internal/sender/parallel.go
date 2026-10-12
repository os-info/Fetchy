// internal/sender/parallel.go
package sender

// ChunkDispatcher distributes chunk indices across worker goroutines.
// Workers read from the Work() channel and process chunks independently.
type ChunkDispatcher struct {
	ch      chan int
	workers int
}

// NewChunkDispatcher creates a dispatcher for the given number of workers.
// workers must be >= 1; values < 1 are clamped to 1.
func NewChunkDispatcher(workers int) *ChunkDispatcher {
	if workers < 1 {
		workers = 1
	}
	return &ChunkDispatcher{
		ch:      make(chan int, workers*2), // buffered to prevent blocking
		workers: workers,
	}
}

// Send enqueues a chunk index for processing.
func (d *ChunkDispatcher) Send(chunkIdx int) {
	d.ch <- chunkIdx
}

// Work returns the channel workers should range over.
func (d *ChunkDispatcher) Work() <-chan int {
	return d.ch
}

// Close signals that no more chunks will be sent.
func (d *ChunkDispatcher) Close() {
	close(d.ch)
}

// Workers returns the number of workers.
func (d *ChunkDispatcher) Workers() int {
	return d.workers
}
