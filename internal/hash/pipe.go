package hash

import (
	"context"
	"hash"
	"io"
	"sync"
)

// Whole-file pass I/O. The caller's goroutine reads pipeBufSize bytes at a
// time into one of pipeBufs rotating buffers; every algorithm hashes on its
// own goroutine. Reading buffer k+1 overlaps hashing buffer k, and the
// algorithms (sha256, sha3-256) run side by side, so a pass costs about
// max(read, slowest algorithm) instead of read + every algorithm.
//
// Each algorithm still sees exactly the same bytes in the same order as a
// plain io.Copy, so digests are unchanged.
const (
	pipeBufSize = 2 << 20
	pipeBufs    = 3
)

var pipeBufPool = sync.Pool{New: func() any {
	b := make([]byte, pipeBufSize)
	return &b
}}

type pipeBuf struct {
	data *[]byte
	n    int
	wg   sync.WaitGroup // one count per algorithm still hashing data[:n]
}

// pipeHash hashes r to EOF into hs. onHashed (may be nil) is called on the
// caller's goroutine with the size of each buffer once every algorithm has
// hashed it, so the reported total never runs ahead of the digests. It
// returns the bytes hashed. On a read error or ctx cancellation it stops,
// waits for the hash goroutines and returns the error; hs are then partial.
func pipeHash(ctx context.Context, r io.Reader, hs []hash.Hash, onHashed func(n int64)) (int64, error) {
	bufs := make([]*pipeBuf, pipeBufs)
	for i := range bufs {
		bufs[i] = &pipeBuf{data: pipeBufPool.Get().(*[]byte)}
	}
	chans := make([]chan *pipeBuf, len(hs))
	var workers sync.WaitGroup
	for i, h := range hs {
		ch := make(chan *pipeBuf, pipeBufs)
		chans[i] = ch
		workers.Add(1)
		go func() {
			defer workers.Done()
			for b := range ch {
				h.Write((*b.data)[:b.n]) // hash.Hash.Write never returns an error
				b.wg.Done()
			}
		}()
	}
	defer func() {
		for _, ch := range chans {
			close(ch)
		}
		workers.Wait()
		for _, b := range bufs {
			pipeBufPool.Put(b.data)
		}
	}()

	var total int64
	settle := func(b *pipeBuf) {
		b.wg.Wait()
		if b.n > 0 {
			total += int64(b.n)
			if onHashed != nil {
				onHashed(int64(b.n))
			}
			b.n = 0
		}
	}
	i := 0
	for ; ; i++ {
		b := bufs[i%len(bufs)]
		settle(b)
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, err := io.ReadFull(r, *b.data)
		if n > 0 {
			b.n = n
			b.wg.Add(len(chans))
			for _, ch := range chans {
				ch <- b
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return total, err
		}
	}
	// Settle the buffers still in flight, oldest first.
	for k := 1; k <= len(bufs); k++ {
		settle(bufs[(i+k)%len(bufs)])
	}
	return total, nil
}

// hashFrom feeds r to EOF through the pipeline.
func (h *FileHasher) hashFrom(ctx context.Context, r io.Reader, onHashed func(n int64)) error {
	n, err := pipeHash(ctx, r, h.hashes, onHashed)
	h.bytes += n
	return err
}
