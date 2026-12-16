package sender

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/os-info/Fetchy/internal/chunk"
	"github.com/os-info/Fetchy/internal/transport"
)

// Send window (P2). The reader no longer keeps "two unsealed pieces and
// waits for each probe". It reads ahead while the bytes of tracked, not yet
// acknowledged pieces fit in a byte window, sends the probe hash for a piece
// without waiting, and lets the answer arrive asynchronously:
//
//   - have: the receiver already holds matching bytes; the piece is done.
//   - reject: the blocks go to the scheduler (enqueue).
//   - no answer within the piece deadline, or the probe's connection dies:
//     the blocks are enqueued anyway (the receiver verifies them).
//
// Integrity rules do not change: a piece counts only after the receiver
// re-reads it from disk, SHA-256 matches and it answers have; the final
// whole-file hash is unchanged.
//
// Memory is bounded by the window (block data of tracked pieces) plus one
// piece being read. The window is sized from the receiver's credit grant
// and a running bandwidth-delay estimate, clamped to [2 pieces,
// maxSendWindow]; Config.SendWindow pins it.

const (
	// maxSendWindow caps the automatic window (block data held in RAM).
	maxSendWindow int64 = 256 << 20
	// maxWindowPieces bounds per-piece bookkeeping for trees of tiny files.
	maxWindowPieces = 4096
	// rateSampleEvery is the minimum interval of one delivery-rate sample.
	rateSampleEvery = 250 * time.Millisecond
)

// sendWindow is owned by the reader goroutine (streamReader, drain).
type sendWindow struct {
	list  []uint32 // tracked pieces in read order, not yet reaped
	bytes int64    // sum of their sizes
}

// rateEst keeps a smoothed round-trip time (hash frame to have or reject)
// and delivery rate (acknowledged bytes per second).
type rateEst struct {
	mu       sync.Mutex
	srtt     time.Duration
	rate     float64
	winStart time.Time
	winBytes int64
}

func (e *rateEst) rttSample(d time.Duration) {
	if d <= 0 {
		return
	}
	e.mu.Lock()
	if e.srtt == 0 {
		e.srtt = d
	} else {
		e.srtt = (7*e.srtt + d) / 8
	}
	e.mu.Unlock()
}

func (e *rateEst) acked(n int64, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.winStart.IsZero() {
		e.winStart = now
		return
	}
	e.winBytes += n
	dt := now.Sub(e.winStart)
	if dt < rateSampleEvery {
		return
	}
	r := float64(e.winBytes) / dt.Seconds()
	if e.rate == 0 {
		e.rate = r
	} else {
		e.rate = 0.75*e.rate + 0.25*r
	}
	e.winStart = now
	e.winBytes = 0
}

// bdp is the estimated bandwidth-delay product in bytes (0 until measured).
func (e *rateEst) bdp() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return int64(e.rate * e.srtt.Seconds())
}

// windowLimit is the byte budget for tracked, unacknowledged pieces.
//
// In flight on the wire can never exceed the receiver's credit (credit
// returns only with have), so the window is that credit plus read-ahead:
// one piece per connection, plus twice the measured BDP so pieces waiting
// a round trip for their probe answer do not starve the writers.
func (x *v2xfer) windowLimit() int64 {
	var piece int64 = 4 << 20
	if x.m != nil && x.m.PieceSize > 0 {
		piece = x.m.PieceSize
	}
	var w int64
	if x.s != nil && x.s.config.SendWindow > 0 {
		w = x.s.config.SendWindow
	} else {
		conns := int64(len(x.conns))
		if conns < 1 {
			conns = 1
		}
		w = int64(x.initCredit) + conns*piece + 2*x.est.bdp()
		if w > maxSendWindow {
			w = maxSendWindow
		}
	}
	if min := 2 * piece; w < min {
		w = min
	}
	return w
}

type admitResult int

const (
	admitHave    admitResult = iota // receiver already has the piece
	admitQueued                     // blocks handed to the scheduler
	admitProbing                    // probe sent; answer arrives later
)

// admit puts a freshly tracked piece in the window and either probes it
// (asynchronously) or queues its blocks.
func (x *v2xfer) admit(p uint32) admitResult {
	x.mu.Lock()
	ps := x.pieces[p]
	if ps == nil {
		x.mu.Unlock()
		return admitHave
	}
	var size int64
	for _, b := range ps.blocks {
		size += int64(len(b.Data))
	}
	ps.size = size
	x.mu.Unlock()
	x.win.list = append(x.win.list, p)
	x.win.bytes += size

	if x.sched.hasPiece(p) {
		return admitHave
	}
	if !x.needProbe(p) {
		x.mu.Lock()
		ps.noProbe = true
		x.mu.Unlock()
		x.trace.ev("noprobe", p, 0, 0)
		x.enqueue(p)
		return admitQueued
	}
	x.mu.Lock()
	ps.probing = true
	ps.probeAt = time.Now()
	x.mu.Unlock()
	if !x.sendProbe(p) {
		// No connection took the probe: send the blocks, the receiver
		// verifies them either way.
		x.enqueue(p)
		if x.sched.hasPiece(p) {
			return admitHave
		}
		return admitQueued
	}
	return admitProbing
}

// needProbe reports whether a probe hash can save the piece body. Without
// a receiver hint every piece is probed (the behaviour of older versions).
func (x *v2xfer) needProbe(p uint32) bool {
	if x.hint == nil || int(p) >= x.hint.N() || x.hint.Has(p) {
		return true
	}
	// The receiver holds no data for this piece: a hole reads as zeros, so
	// only an all-zero piece can match.
	return x.pieceAllZero(p)
}

// pieceAllZero reports whether every byte of tracked piece p is zero.
func (x *v2xfer) pieceAllZero(p uint32) bool {
	x.mu.Lock()
	ps := x.pieces[p]
	var blocks []chunk.Block
	if ps != nil {
		blocks = ps.blocks
	}
	x.mu.Unlock()
	for _, b := range blocks {
		for d := b.Data; len(d) > 0; {
			n := min(len(d), len(zeroBlock))
			if !bytes.Equal(d[:n], zeroBlock[:n]) {
				return false
			}
			d = d[n:]
		}
	}
	return true
}

var zeroBlock = make([]byte, 64<<10)

// sendProbe writes the probe hash for p on the next live connection and
// reports whether it went out.
func (x *v2xfer) sendProbe(p uint32) bool {
	x.s.workersMu.Lock()
	conns := append([]transport.Framer(nil), x.s.workers...)
	x.s.workersMu.Unlock()
	for n := 0; n < len(conns); n++ {
		x.probeRR++
		fc := conns[x.probeRR%len(conns)]
		if fc == nil {
			continue
		}
		if w := x.watchOf(fc); w != nil && w.closed.Load() {
			continue
		}
		if err := x.maybeSendHash(fc, p); err != nil {
			continue
		}
		x.mu.Lock()
		ps := x.pieces[p]
		sent := ps != nil && ps.hashSent
		x.mu.Unlock()
		if sent {
			atomic.AddInt64(&x.s.probes, 1)
		}
		if sent || x.sched.hasPiece(p) {
			return true
		}
	}
	return false
}

// enqueue hands a piece's blocks to the scheduler once.
func (x *v2xfer) enqueue(p uint32) {
	x.mu.Lock()
	ps := x.pieces[p]
	if ps == nil || ps.queued {
		x.mu.Unlock()
		return
	}
	ps.queued = true
	ps.probing = false
	blocks := ps.blocks
	x.mu.Unlock()
	x.trace.ev("enqueue", p, 0, 0)
	x.sched.EnqueueFile(p, blocks)
}

// releaseProbes enqueues every piece still waiting for a probe answer. It
// runs when a connection dies (its probes may be lost) and on probe
// timeouts; a late have for such a piece is harmless (Next drops it, the
// receiver ignores bytes for a piece it has).
func (x *v2xfer) releaseProbes(olderThan time.Duration) {
	now := time.Now()
	x.mu.Lock()
	var due []uint32
	for p, ps := range x.pieces {
		if ps.probing && !ps.queued && (olderThan <= 0 || now.Sub(ps.probeAt) >= olderThan) {
			due = append(due, p)
		}
	}
	x.mu.Unlock()
	for _, p := range due {
		if x.sched.hasPiece(p) {
			continue
		}
		x.trace.ev("probe_timeout", p, 0, 0)
		x.enqueue(p)
	}
}

// reap drops acknowledged pieces from the window (in any order) and frees
// their block data. matched is true when the piece needed no body (probe
// have or already present).
func (x *v2xfer) reap(cb func(p uint32, matched bool)) {
	kept := x.win.list[:0]
	for _, p := range x.win.list {
		if !x.sched.hasPiece(p) {
			kept = append(kept, p)
			continue
		}
		x.mu.Lock()
		var size int64
		queued := false
		if ps := x.pieces[p]; ps != nil {
			size, queued = ps.size, ps.queued
		}
		x.mu.Unlock()
		x.win.bytes -= size
		x.forgetPiece(p)
		if cb != nil {
			cb(p, !queued)
		}
	}
	x.win.list = kept
}

// waitWindow blocks the reader until a piece of next bytes fits.
func (x *v2xfer) waitWindow(ctx context.Context, next int64, cb func(uint32, bool)) error {
	var t0 time.Time
	for {
		x.reap(cb)
		lim := x.windowLimit()
		if len(x.win.list) == 0 || (x.win.bytes+next <= lim && len(x.win.list) < maxWindowPieces) {
			if !t0.IsZero() {
				x.trace.ev("window_done", 0, x.win.bytes, lim)
			}
			return nil
		}
		if t0.IsZero() {
			t0 = time.Now()
			x.trace.ev("window_wait", 0, x.win.bytes, lim)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := x.fatalErr(); err != nil {
			return err
		}
		x.sched.waitPieces(ctx.Done(), x.win.list)
	}
}

// drain waits for every piece in the window to be acknowledged.
func (x *v2xfer) drain(ctx context.Context) error {
	if err := x.waitHave(ctx, x.win.list); err != nil {
		return err
	}
	x.reap(nil)
	return nil
}

// noteAck feeds the estimator when a have or probe reject arrives.
func (x *v2xfer) noteAck(p uint32, have bool) {
	now := time.Now()
	x.mu.Lock()
	var at time.Time
	var size int64
	if ps := x.pieces[p]; ps != nil {
		at, size = ps.hashAt, ps.size
		ps.hashAt = time.Time{}
	}
	x.mu.Unlock()
	if !at.IsZero() {
		x.est.rttSample(now.Sub(at))
	}
	if have && size > 0 {
		x.est.acked(size, now)
	}
}
