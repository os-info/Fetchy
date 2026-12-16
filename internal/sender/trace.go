package sender

import (
	"bufio"
	"fmt"
	"os"
	"sync"
	"time"
)

// sendTrace records v2 send-path timing when FETCHY_SEND_TRACE names a file.
// It is a diagnostic aid (off by default, nil-safe, no cost when off): one
// line per event, "<µs since start> <event> <piece> <a> <b>". The event
// names are documented in docs/send-window.md (P2/P3 design notes).
type sendTrace struct {
	mu sync.Mutex
	f  *os.File
	w  *bufio.Writer
	t0 time.Time
}

// openSendTrace opens the trace file named by FETCHY_SEND_TRACE, or returns
// nil. A file that cannot be created disables tracing; it never fails a send.
func openSendTrace() *sendTrace {
	path := os.Getenv("FETCHY_SEND_TRACE")
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetchy: warning: send trace disabled: %v\n", err)
		return nil
	}
	return &sendTrace{f: f, w: bufio.NewWriterSize(f, 1<<16), t0: time.Now()}
}

func (t *sendTrace) ev(name string, piece uint32, a, b int64) {
	if t == nil {
		return
	}
	us := time.Since(t.t0).Microseconds()
	t.mu.Lock()
	if t.w != nil {
		_, _ = fmt.Fprintf(t.w, "%d %s %d %d %d\n", us, name, piece, a, b)
	}
	t.mu.Unlock()
}

func (t *sendTrace) close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.w != nil {
		_ = t.w.Flush()
		_ = t.f.Close()
		t.w = nil
	}
}
