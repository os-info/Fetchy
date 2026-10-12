package ratelimit

import (
	"context"
	"io"
)

// Writer wraps an io.Writer with rate limiting.
// It implements io.Writer and applies bandwidth limiting to all writes.
type Writer struct {
	w       io.Writer
	limiter *Limiter
	ctx     context.Context
}

// NewWriter creates a rate-limited writer using context.Background().
func NewWriter(w io.Writer, limiter *Limiter) *Writer {
	return NewWriterContext(context.Background(), w, limiter)
}

// NewWriterContext creates a rate-limited writer with the given context.
// The context is used for cancellation during rate limiting waits.
func NewWriterContext(ctx context.Context, w io.Writer, limiter *Limiter) *Writer {
	if ctx == nil {
		ctx = context.Background()
	}
	return &Writer{
		w:       w,
		limiter: limiter,
		ctx:     ctx,
	}
}

// Write implements io.Writer with rate limiting.
// It waits for permission from the limiter before writing data.
// Returns the number of bytes written and any error encountered.
func (w *Writer) Write(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}

	// Wait for rate limiter permission
	if err := w.limiter.Wait(w.ctx, int64(len(p))); err != nil {
		return 0, err
	}

	// Perform the actual write
	return w.w.Write(p)
}
