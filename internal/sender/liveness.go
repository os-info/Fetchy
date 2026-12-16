package sender

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/os-info/Fetchy/internal/chunk"
	"github.com/os-info/Fetchy/internal/transport"
)

type connWatch struct {
	x  *v2xfer
	fc transport.Framer
	id int // index in v2xfer.conns (trace and tests)

	lastW  atomic.Int64
	lastR  atomic.Int64
	piece  atomic.Uint32
	pieceT atomic.Int64
	active atomic.Bool
	misses atomic.Int32
	closed atomic.Bool
	pacing atomic.Bool // writer is waiting on --rate-limit; hold the piece deadline
}

func newConnWatch(x *v2xfer, fc transport.Framer) *connWatch {
	w := &connWatch{x: x, fc: fc}
	now := time.Now().UnixNano()
	w.lastW.Store(now)
	w.lastR.Store(now)
	return w
}

func (w *connWatch) noteWrite() {
	w.lastW.Store(time.Now().UnixNano())
}

func (w *connWatch) noteRecv() {
	w.lastR.Store(time.Now().UnixNano())
}

func (w *connWatch) notePiece(piece uint32) {
	if w.piece.Load() != piece {
		w.misses.Store(0)
	}
	w.piece.Store(piece)
	w.pieceT.Store(time.Now().UnixNano())
	w.active.Store(true)
}

func (w *connWatch) clearPiece(piece uint32) {
	if w.active.Load() && w.piece.Load() == piece {
		w.active.Store(false)
		w.misses.Store(0)
	}
}

func livenessTick(cfg Config) time.Duration {
	d := 50 * time.Millisecond
	if cfg.Keepalive > 0 && cfg.Keepalive/4 < d {
		d = cfg.Keepalive / 4
	}
	if idle := cfg.idleTimeout() / 4; idle > 0 && idle < d {
		d = idle
	}
	if pd := cfg.pieceDeadline() / 4; pd > 0 && pd < d {
		d = pd
	}
	if d < 5*time.Millisecond {
		return 5 * time.Millisecond
	}
	return d
}

func (w *connWatch) loop(ctx context.Context) {
	cfg := w.x.s.config
	ka := cfg.Keepalive
	idle := cfg.idleTimeout()
	deadline := cfg.pieceDeadline()
	t := time.NewTicker(livenessTick(cfg))
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if w.x.sched.Done() || w.x.fatalErr() != nil {
				return
			}
			now := time.Now()
			if ka > 0 && now.Sub(time.Unix(0, w.lastW.Load())) >= ka {
				_ = w.fc.SetWriteDeadline(now.Add(5 * time.Second))
				if err := w.fc.WriteMessage(nil); err != nil {
					w.close()
					return
				}
				w.noteWrite()
			}
			if now.Sub(time.Unix(0, w.lastR.Load())) >= idle {
				w.close()
				return
			}
			if w.active.Load() && !w.pacing.Load() && now.Sub(time.Unix(0, w.pieceT.Load())) >= deadline &&
				now.Sub(time.Unix(0, w.lastR.Load())) >= deadline {
				w.onPieceMiss()
			}
		}
	}
}

func (w *connWatch) onPieceMiss() {
	n := w.misses.Add(1)
	p := w.piece.Load()
	w.pieceT.Store(time.Now().UnixNano())
	w.x.requeuePiece(p)
	if n >= 2 {
		w.close()
	}
}

func (w *connWatch) close() {
	if w.closed.CompareAndSwap(false, true) {
		_ = w.fc.SetWriteDeadline(time.Now())
		_ = w.fc.SetReadDeadline(time.Now())
		_ = w.fc.Close()
		w.x.sched.broadcast()
	}
}

func (x *v2xfer) requeuePiece(piece uint32) {
	x.mu.Lock()
	ps := x.pieces[piece]
	if ps == nil {
		x.mu.Unlock()
		return
	}
	ps.gen++
	ps.got = nil
	ps.hashSent = false
	ps.hashSending = false
	ps.verifySent = false
	ps.retryVerify = false
	blocks := append([]chunk.Block(nil), ps.blocks...)
	x.mu.Unlock()
	x.sched.requeueMissing(piece, blocks)
}

func (x *v2xfer) clearPieceDeadline(piece uint32) {
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, w := range x.watches {
		w.clearPiece(piece)
	}
}

func (x *v2xfer) signalPathFailed() {
	x.pathFailOnce.Do(func() {
		if x.s.config.OnPathFailed != nil {
			x.s.config.OnPathFailed()
		}
	})
	x.setFatal(ErrPathFailed)
}
