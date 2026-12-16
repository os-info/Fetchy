package sender

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/chunk"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/state"
	"github.com/os-info/Fetchy/internal/transport"
)

// pipeConn is a transport.Framer over net.Pipe with length-prefix framing.
type pipeConn struct {
	net.Conn
	wmu sync.Mutex
}

func newPipePair() (*pipeConn, *pipeConn) {
	a, b := net.Pipe()
	return &pipeConn{Conn: a}, &pipeConn{Conn: b}
}

func (c *pipeConn) WriteMessage(data []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := c.Conn.Write(hdr[:]); err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	_, err := c.Conn.Write(data)
	return err
}

func (c *pipeConn) ReadMessageWithLimit(max uint32) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > max {
		return nil, errors.New("frame too large")
	}
	if n == 0 {
		return []byte{}, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.Conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// countingConn counts length-0 (keepalive) writes.
type countingConn struct {
	transport.Framer
	keepalives *atomic.Int32
}

func (c *countingConn) WriteMessage(data []byte) error {
	if len(data) == 0 {
		c.keepalives.Add(1)
	}
	return c.Framer.WriteMessage(data)
}

// stuckConn never reads; SetReadDeadline is ignored. Close unblocks waiters.
type stuckConn struct {
	closed chan struct{}
	once   sync.Once
}

func newStuckConn() *stuckConn {
	return &stuckConn{closed: make(chan struct{})}
}

func (c *stuckConn) WriteMessage([]byte) error {
	<-c.closed
	return net.ErrClosed
}

func (c *stuckConn) ReadMessageWithLimit(uint32) ([]byte, error) {
	<-c.closed
	return nil, net.ErrClosed
}

func (c *stuckConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *stuckConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stuckConn) SetWriteDeadline(time.Time) error { return nil }
func (c *stuckConn) RemoteAddr() net.Addr             { return nil }

func (c *stuckConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

func livenessManifest(t *testing.T, dir, name string, payload []byte, pieceSize, blockSize int64) (*manifest.Manifest, string) {
	t.Helper()
	src := filepath.Join(dir, name)
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	m := manifest.NewManifest()
	m.PieceSize = pieceSize
	m.BlockSize = blockSize
	m.AddFile(manifest.FileMeta{
		Path:    name,
		Size:    info.Size(),
		Mode:    uint32(info.Mode()),
		ModTime: info.ModTime(),
	})
	applyV2Sizes(m, pieceSize, blockSize)
	return m, dir
}

func pipeSender(cfg Config) *Sender {
	s := NewSender(cfg)
	s.session = protocol.NewSession("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "", nil)
	return s
}

// mockV2Peer speaks the v2 data plane on one pipe end (no TLS).
// haveDelay waits after the first hash before sending have (keepalive window).
// hold drains frames and never sends have.
type mockV2Peer struct {
	fc        transport.Framer
	buf       []byte
	pieceSize int
	haveDelay time.Duration
	hold      bool
}

func (p *mockV2Peer) run(ctx context.Context) error {
	pendingHave := map[uint32][32]byte{}
	delayDone := p.haveDelay == 0
	deadline := time.Now().Add(p.haveDelay)
	if !p.hold {
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					_ = p.fc.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
					_ = p.fc.WriteMessage(nil)
				}
			}
		}()
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		_ = p.fc.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
		data, err := p.fc.ReadMessageWithLimit(transport.MaxV2FrameSize)
		if err != nil {
			if p.hold {
				continue
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if !delayDone && !time.Now().Before(deadline) {
					delayDone = true
					if err := p.flushHave(pendingHave); err != nil {
						return err
					}
				}
				continue
			}
			return err
		}
		if len(data) == 0 {
			continue
		}
		f, err := protocol.DecodeFrame(data)
		if err != nil {
			return err
		}
		switch f.Type {
		case protocol.FramePiece:
			piece, off, length, body, err := protocol.DecodePiece(f.Payload)
			if err != nil {
				return err
			}
			start := int(piece)*p.pieceSize + int(off)
			end := start + int(length)
			if end > len(p.buf) {
				return errors.New("piece write past buffer")
			}
			copy(p.buf[start:end], body)
		case protocol.FrameHash:
			piece, sum, err := protocol.DecodeHash(f.Payload)
			if err != nil {
				return err
			}
			if p.hold {
				continue
			}
			start := int(piece) * p.pieceSize
			end := start + p.pieceSize
			if end > len(p.buf) {
				end = len(p.buf)
			}
			if start < 0 || start >= len(p.buf) || end <= start {
				return errors.New("hash piece out of range")
			}
			got := sha256.Sum256(p.buf[start:end])
			if got != sum {
				_ = p.fc.SetWriteDeadline(time.Now().Add(time.Second))
				inner, err := protocol.EncodeFrame(protocol.Frame{
					Type:    protocol.FrameReject,
					Payload: protocol.EncodeReject(piece, 0, 1),
				})
				if err != nil {
					return err
				}
				if err := p.fc.WriteMessage(inner); err != nil {
					return err
				}
				continue
			}
			pendingHave[piece] = sum
			if delayDone {
				if err := p.flushHave(pendingHave); err != nil {
					return err
				}
			}
		case protocol.FrameComplete:
			return nil
		}
		if !delayDone && !time.Now().Before(deadline) {
			delayDone = true
			if err := p.flushHave(pendingHave); err != nil {
				return err
			}
		}
	}
}

func (p *mockV2Peer) flushHave(pending map[uint32][32]byte) error {
	for piece, sum := range pending {
		start := int(piece) * p.pieceSize
		end := start + p.pieceSize
		if end > len(p.buf) {
			end = len(p.buf)
		}
		got := sha256.Sum256(p.buf[start:end])
		if got != sum {
			return errors.New("hash mismatch in mock peer")
		}
		_ = p.fc.SetWriteDeadline(time.Now().Add(time.Second))
		if err := writeFrame(p.fc, protocol.FrameHave, protocol.EncodeHave(piece)); err != nil {
			return err
		}
		if n := end - start; n > 0 {
			_ = writeFrame(p.fc, protocol.FrameCredit, protocol.EncodeCredit(uint32(n)))
		}
		delete(pending, piece)
	}
	return nil
}

func TestKeepalive_Silent120sDoesNotDrop(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	a, b := newPipePair()
	t.Cleanup(func() { a.Close(); b.Close() })

	var ka atomic.Int32
	counted := &countingConn{Framer: a, keepalives: &ka}

	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		for {
			data, err := b.ReadMessageWithLimit(transport.MaxV2FrameSize)
			if err != nil {
				return
			}
			_ = data // drain keepalives; do not reply (no reader on this pump)
		}
	}()

	s := NewSender(Config{
		Keepalive:     50 * time.Millisecond,
		IdleTimeout:   2 * time.Second,
		PieceDeadline: 2 * time.Second,
	})
	x := &v2xfer{s: s, sched: NewScheduler(state.NewBitfield(1), 1, 100)}
	w := newConnWatch(x, counted)
	go w.loop(ctx)

	deadline := time.Now().Add(160 * time.Millisecond)
	for time.Now().Before(deadline) && ka.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if ka.Load() == 0 {
		t.Fatal("expected a length-0 keepalive write during idle")
	}
	if err := counted.WriteMessage([]byte{1}); err != nil {
		t.Fatalf("conn dropped after keepalive: %v", err)
	}
	cancel()
	a.Close()
	<-peerDone
}

func TestIdle180sDropsOneConnSessionLives(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	srcDir := t.TempDir()
	payload := bytes.Repeat([]byte("i"), 4096)
	m, base := livenessManifest(t, srcDir, "f.bin", payload, 4096, 1024)

	goodA, goodB := newPipePair()
	t.Cleanup(func() { goodA.Close(); goodB.Close() })
	stub := newStuckConn()

	peer := &mockV2Peer{
		fc:        goodB,
		buf:       make([]byte, len(payload)),
		pieceSize: 4096,
	}
	peerErr := make(chan error, 1)
	go func() { peerErr <- peer.run(ctx) }()

	s := pipeSender(Config{
		Keepalive:     0,
		IdleTimeout:   30 * time.Millisecond,
		PieceDeadline: 2 * time.Second,
		Connections:   2,
		PieceSize:     4096,
		BlockSize:     1024,
	})
	s.injectedConns = []transport.Framer{goodA, stub}

	if err := s.sendPieces(ctx, m, base); err != nil {
		t.Fatalf("sendPieces: %v", err)
	}
	if err := <-peerErr; err != nil {
		t.Fatalf("peer: %v", err)
	}
	if !stub.isClosed() {
		t.Fatal("expected idle stub conn to be closed")
	}
	if !bytes.Equal(peer.buf, payload) {
		t.Fatal("good conn did not finish the 4 KiB file")
	}
}

func TestDeadline_HoldReceiverThenPathFailed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	srcDir := t.TempDir()
	payload := bytes.Repeat([]byte("d"), 1024)
	m, base := livenessManifest(t, srcDir, "f.bin", payload, 1024, 1024)

	a, b := newPipePair()
	t.Cleanup(func() { a.Close(); b.Close() })

	peer := &mockV2Peer{
		fc:        b,
		buf:       make([]byte, len(payload)),
		pieceSize: 1024,
		hold:      true,
	}
	go func() { _ = peer.run(ctx) }()

	var fails atomic.Int32
	s := pipeSender(Config{
		Keepalive:     0,
		IdleTimeout:   2 * time.Second,
		PieceDeadline: 20 * time.Millisecond,
		Connections:   1,
		PieceSize:     1024,
		BlockSize:     1024,
		OnPathFailed:  func() { fails.Add(1) },
	})
	s.injectedConns = []transport.Framer{a}

	err := s.sendPieces(ctx, m, base)
	if !errors.Is(err, ErrPathFailed) {
		t.Fatalf("sendPieces err = %v, want ErrPathFailed", err)
	}
	if n := fails.Load(); n != 1 {
		t.Fatalf("OnPathFailed called %d times, want 1", n)
	}
}

func TestDeadline_HaveResetsMisses(t *testing.T) {
	s := NewSender(Config{
		IdleTimeout:   2 * time.Second,
		PieceDeadline: 20 * time.Millisecond,
	})
	s.config.Keepalive = 0
	fc := newStuckConn()
	x := &v2xfer{
		s:       s,
		sched:   NewScheduler(state.NewBitfield(1), 1, 100),
		pieces:  map[uint32]*pieceSend{0: {blocks: []chunk.Block{{Piece: 0, Data: []byte("x")}}}},
		watches: make(map[transport.Framer]*connWatch),
	}
	w := newConnWatch(x, fc)
	x.watches[fc] = w
	w.notePiece(0)

	w.onPieceMiss()
	if got := w.misses.Load(); got != 1 {
		t.Fatalf("misses after first stall = %d, want 1", got)
	}
	if fc.isClosed() {
		t.Fatal("conn closed after one miss")
	}

	x.clearPieceDeadline(0) // have for the watched piece
	if got := w.misses.Load(); got != 0 {
		t.Fatalf("misses after have = %d, want 0", got)
	}

	w.notePiece(0)
	w.onPieceMiss()
	if got := w.misses.Load(); got != 1 {
		t.Fatalf("misses after later stall = %d, want 1 (not 2)", got)
	}
	if fc.isClosed() {
		t.Fatal("conn closed on miss 1 after have reset; want miss 2 to close")
	}
}

func TestSendPieces_FourPiecesWindowed(t *testing.T) {
	// With a two-piece send window, sendPieces tracks at most two pieces; a
	// 4-piece file must finish.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	srcDir := t.TempDir()
	payload := bytes.Repeat([]byte("p"), 4096*4)
	m, base := livenessManifest(t, srcDir, "f.bin", payload, 4096, 1024)

	a, b := newPipePair()
	t.Cleanup(func() { a.Close(); b.Close() })

	peer := &mockV2Peer{
		fc:        b,
		buf:       make([]byte, len(payload)),
		pieceSize: 4096,
	}
	peerErr := make(chan error, 1)
	go func() { peerErr <- peer.run(ctx) }()

	s := pipeSender(Config{
		IdleTimeout:   2 * time.Second,
		PieceDeadline: 2 * time.Second,
		Connections:   1,
		PieceSize:     4096,
		BlockSize:     1024,
		SendWindow:    2 * 4096,
	})
	s.config.Keepalive = 0
	s.injectedConns = []transport.Framer{a}

	if err := s.sendPieces(ctx, m, base); err != nil {
		t.Fatalf("sendPieces: %v", err)
	}
	if err := <-peerErr; err != nil {
		t.Fatalf("peer: %v", err)
	}
	if !bytes.Equal(peer.buf, payload) {
		t.Fatal("4-piece payload mismatch")
	}
	if n := s.MaxTrackedPieces(); n > 2 {
		t.Fatalf("tracked pieces peaked at %d, want ≤ 2 (windowed Send)", n)
	}
}
