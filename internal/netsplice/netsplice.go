// Package netsplice relays bytes between two connections for the relay and
// the redirector, with one idle clock shared by both directions.
package netsplice

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// session is one relayed pair. Each direction copies with io.Copy so
// TCPConn.ReadFrom (Linux splice) applies when both legs are plain TCP. Each
// io.Copy runs under a short read deadline (tick); a read timeout leaves no
// data in flight (net splice drains its pipe before the next read, the
// generic copy holds nothing), so the copy resumes and the shared idle clock
// decides. A write timeout can lose data held in flight, so it ends the
// session.
type session struct {
	idle  time.Duration
	tick  time.Duration
	until time.Time
	last  atomic.Int64 // UnixNano of the last copy round that moved bytes
	a, b  net.Conn
	once  sync.Once
}

// Run relays a <-> b until both directions reach EOF (each EOF is passed on
// as a half-close), a read or write fails, no byte moves in EITHER direction
// for idle, until passes, or ctxDone closes. prefixA is written to b before
// a's stream (bytes already read from a), prefixB to a. It returns the bytes
// copied a->b and b->a, prefixes included.
//
// Traffic in one direction keeps the whole session alive: a connection that
// only carries keepalives one way, with nothing coming back, is not idle.
func Run(ctxDone <-chan struct{}, a net.Conn, prefixA []byte, b net.Conn, prefixB []byte, idle time.Duration, until time.Time) (aToB, bToA int64) {
	tick := idle / 8
	if tick <= 0 {
		tick = idle
	}
	s := &session{idle: idle, tick: tick, until: until, a: a, b: b}
	s.last.Store(time.Now().UnixNano())

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctxDone:
			s.abort()
		case <-stop:
		}
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		aToB = s.copy(b, a, prefixA)
	}()
	bToA = s.copy(a, b, prefixB)
	<-done
	return aToB, bToA
}

// abort closes both legs so the other direction stops at once.
func (s *session) abort() {
	s.once.Do(func() {
		_ = s.a.Close()
		_ = s.b.Close()
	})
}

func (s *session) touch() { s.last.Store(time.Now().UnixNano()) }

// idleOver reports whether the session has been silent past the limit. The
// other direction reports its bytes at least once per tick, so allowing one
// extra tick means a session is closed only after a real gap of idle.
func (s *session) idleOver(now time.Time) bool {
	return now.Sub(time.Unix(0, s.last.Load())) >= s.idle+s.tick
}

func (s *session) copy(dst, src net.Conn, prefix []byte) (n int64) {
	if len(prefix) > 0 {
		_ = dst.SetWriteDeadline(time.Now().Add(s.idle))
		w, err := dst.Write(prefix)
		n += int64(w)
		if err != nil {
			s.abort()
			return n
		}
		s.touch()
	}
	for {
		now := time.Now()
		if !now.Before(s.until) {
			s.abort()
			return n
		}
		rd := now.Add(s.tick)
		if rd.After(s.until) {
			rd = s.until
		}
		// The write deadline is always later than the read deadline, so a
		// timeout seen before it passed was the (resumable) read timeout.
		wd := now.Add(s.idle + s.tick)
		_ = src.SetReadDeadline(rd)
		_ = dst.SetWriteDeadline(wd)
		w, err := io.Copy(dst, src)
		n += w
		if w > 0 {
			s.touch()
		}
		if err == nil {
			// EOF from src: pass the half-close on, keep the other way open.
			CloseWrite(dst)
			return n
		}
		now = time.Now()
		if !errors.Is(err, os.ErrDeadlineExceeded) || !now.Before(wd) || s.idleOver(now) {
			s.abort()
			return n
		}
	}
}

// CloseWrite half-closes c: TCP FIN for a *net.TCPConn, close_notify for a
// *tls.Conn. Anything else is closed fully.
func CloseWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}
