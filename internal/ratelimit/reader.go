package ratelimit

import (
	"context"
	"io"
)

// Reader wraps an io.Reader with rate limiting.
// It implements io.Reader and applies bandwidth limiting to all reads.
type Reader struct {
	r       io.Reader
	limiter *Limiter
	ctx     context.Context
}

// NewReader creates a rate-limited reader using context.Background().
func NewReader(r io.Reader, limiter *Limiter) *Reader {
	return NewReaderContext(context.Background(), r, limiter)
}

// NewReaderContext creates a rate-limited reader with the given context.
// The context is used for cancellation during rate limiting waits.
func NewReaderContext(ctx context.Context, r io.Reader, limiter *Limiter) *Reader {
	if ctx == nil {
		ctx = context.Background()
	}
	return &Reader{
		r:       r,
		limiter: limiter,
		ctx:     ctx,
	}
}

// Read implements io.Reader with rate limiting.
// It reads data first, then waits for permission from the limiter.
// This approach ensures accurate rate limiting based on actual bytes read.
// Returns the number of bytes read and any error encountered.
func (r *Reader) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}

	// Read from underlying reader first
	n, err = r.r.Read(p)
	if n > 0 {
		// Wait for rate limiter permission based on actual bytes read
		if waitErr := r.limiter.Wait(r.ctx, int64(n)); waitErr != nil {
			return n, waitErr
		}
	}

	return n, err
}
