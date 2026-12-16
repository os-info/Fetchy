package sender

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/chunk"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/state"
	"github.com/os-info/Fetchy/internal/transport"
)

// winPeer is an in-memory v2 receiver on several pipe connections, with
// knobs for the send-window tests: out-of-order haves, a corrupted first
// copy of a piece, and a connection that drops mid-window.
type winPeer struct {
	mu        sync.Mutex
	buf       []byte
	pieceSize int
	conns     []*pipeConn

	batch     int             // >0: hold haves and release each batch in reverse order
	corrupt   map[uint32]bool // corrupt the first block of the first copy of these pieces
	dropConn  int             // conn index to close after dropAfter piece frames (-1: none)
	dropAfter int

	frames  map[uint32]int // piece frames received per piece
	probes  map[uint32]int // hash frames for a piece before any of its data
	haves   int
	pending []winHave
	dropped bool
}

type winHave struct {
	c     *pipeConn
	piece uint32
}

func newWinPeer(payloadLen, pieceSize, conns int) (*winPeer, []transport.Framer) {
	p := &winPeer{
		buf:       make([]byte, payloadLen),
		pieceSize: pieceSize,
		corrupt:   map[uint32]bool{},
		dropConn:  -1,
		frames:    map[uint32]int{},
		probes:    map[uint32]int{},
	}
	var senderEnds []transport.Framer
	for i := 0; i < conns; i++ {
		a, b := newPipePair()
		p.conns = append(p.conns, b)
		senderEnds = append(senderEnds, a)
	}
	return p, senderEnds
}

func (p *winPeer) send(c *pipeConn, typ protocol.FrameType, payload []byte) {
	inner, err := protocol.EncodeFrame(protocol.Frame{Type: typ, Payload: payload})
	if err != nil {
		return
	}
	_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_ = c.WriteMessage(inner)
}

func (p *winPeer) flush() {
	p.mu.Lock()
	batch := p.pending
	p.pending = nil
	p.mu.Unlock()
	for i := len(batch) - 1; i >= 0; i-- {
		p.send(batch[i].c, protocol.FrameHave, protocol.EncodeHave(batch[i].piece))
	}
}

func (p *winPeer) run(ctx context.Context) {
	if p.batch > 0 {
		go func() {
			t := time.NewTicker(20 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					p.flush()
				}
			}
		}()
	}
	for i, c := range p.conns {
		go p.serve(ctx, i, c)
	}
}

func (p *winPeer) serve(ctx context.Context, idx int, c *pipeConn) {
	for ctx.Err() == nil {
		_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		data, err := c.ReadMessageWithLimit(transport.MaxV2FrameSize)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		f, err := protocol.DecodeFrame(data)
		if err != nil || len(data) == 0 {
			continue
		}
		switch f.Type {
		case protocol.FramePiece:
			piece, off, length, body, err := protocol.DecodePiece(f.Payload)
			if err != nil {
				return
			}
			start := int(piece)*p.pieceSize + int(off)
			p.mu.Lock()
			copy(p.buf[start:start+int(length)], body)
			if off == 0 && p.corrupt[piece] {
				p.buf[start] ^= 0xff
				delete(p.corrupt, piece)
			}
			p.frames[piece]++
			n := 0
			for _, v := range p.frames {
				n += v
			}
			drop := idx == p.dropConn && !p.dropped && n >= p.dropAfter
			if drop {
				p.dropped = true
			}
			p.mu.Unlock()
			if drop {
				_ = c.Close()
				return
			}
		case protocol.FrameHash:
			piece, sum, err := protocol.DecodeHash(f.Payload)
			if err != nil {
				return
			}
			start := int(piece) * p.pieceSize
			end := min(start+p.pieceSize, len(p.buf))
			p.mu.Lock()
			if p.frames[piece] == 0 {
				p.probes[piece]++
			}
			ok := sha256.Sum256(p.buf[start:end]) == sum
			if ok {
				p.haves++
			}
			hold := ok && p.batch > 0
			if hold {
				p.pending = append(p.pending, winHave{c, piece})
				if len(p.pending) >= p.batch {
					hold = false
				}
			}
			p.mu.Unlock()
			switch {
			case !ok:
				p.send(c, protocol.FrameReject, protocol.EncodeReject(piece, 0, 1))
			case p.batch > 0 && !hold:
				p.flush()
			case p.batch == 0:
				p.send(c, protocol.FrameHave, protocol.EncodeHave(piece))
			}
		}
	}
}

func randomPayload(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func windowSender(conns []transport.Framer, piece int64, window int64) *Sender {
	s := pipeSender(Config{
		IdleTimeout:   3 * time.Second,
		PieceDeadline: 3 * time.Second,
		Connections:   len(conns),
		PieceSize:     piece,
		BlockSize:     1024,
		SendWindow:    window,
	})
	s.config.Keepalive = 0
	s.injectedConns = conns
	return s
}

func runWindowSend(t *testing.T, s *Sender, peer *winPeer, payload []byte, piece int64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	m, base := livenessManifest(t, t.TempDir(), "f.bin", payload, piece, 1024)
	peer.run(ctx)
	if err := s.sendPieces(ctx, m, base); err != nil {
		t.Fatalf("sendPieces: %v", err)
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if !bytes.Equal(peer.buf, payload) {
		t.Fatal("payload mismatch at the peer")
	}
}

// Haves that arrive out of order (reversed per batch) are each matched to
// their piece; the window holds more than the old two pieces but never more
// than SendWindow allows.
func TestSendWindow_OutOfOrderHaves(t *testing.T) {
	const piece, n = 4096, 32
	payload := randomPayload(t, piece*n)
	peer, conns := newWinPeer(len(payload), piece, 4)
	peer.batch = 4
	s := windowSender(conns, piece, 8*piece)
	runWindowSend(t, s, peer, payload, piece)
	if got := s.MaxTrackedPieces(); got > 8 || got < 3 {
		t.Fatalf("tracked pieces peaked at %d, want 3..8 (window of 8 pieces)", got)
	}
	// Nothing is sent twice: no verify re-send overtakes its piece's blocks
	// on another connection (that used to be rejected and resent).
	peer.mu.Lock()
	defer peer.mu.Unlock()
	for p := uint32(0); p < n; p++ {
		if peer.frames[p] != piece/1024 {
			t.Fatalf("piece %d frames=%d, want %d (sent once)", p, peer.frames[p], piece/1024)
		}
	}
}

// A verify reject (corrupt first copy) resends that piece only, once.
func TestSendWindow_VerifyRejectResendsPiece(t *testing.T) {
	const piece, n = 4096, 16
	payload := randomPayload(t, piece*n)
	peer, conns := newWinPeer(len(payload), piece, 2)
	peer.corrupt[5] = true
	s := windowSender(conns, piece, 8*piece)
	runWindowSend(t, s, peer, payload, piece)
	peer.mu.Lock()
	defer peer.mu.Unlock()
	// The resend may stop early: a verify still in flight for the first
	// copy can match once the corrupt block is replaced, and the rest of
	// the queued copy is then dropped. It must resend at least one block.
	if f := peer.frames[5]; f <= piece/1024 || f > 2*piece/1024 {
		t.Fatalf("piece 5 frames=%d, want %d < n <= %d (resent)", f, piece/1024, 2*piece/1024)
	}
	for p := uint32(0); p < n; p++ {
		if p != 5 && peer.frames[p] != piece/1024 {
			t.Fatalf("piece %d frames=%d, want %d (sent once)", p, peer.frames[p], piece/1024)
		}
	}
}

// A data connection that dies mid-window: its in-flight blocks and probes
// move to the surviving connection and the transfer completes intact.
func TestSendWindow_ConnDropMidWindow(t *testing.T) {
	const piece, n = 4096, 32
	payload := randomPayload(t, piece*n)
	peer, conns := newWinPeer(len(payload), piece, 2)
	peer.dropConn, peer.dropAfter = 1, 40
	s := windowSender(conns, piece, 8*piece)
	runWindowSend(t, s, peer, payload, piece)
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if !peer.dropped {
		t.Fatal("test did not drop the connection")
	}
}

// Resume without a have bitfield and without a probe hint (older
// receiver): every piece is probed, the pieces the peer already holds are
// answered with have and never sent.
func TestSendWindow_ResumeProbesSkipPresentPieces(t *testing.T) {
	const piece, n = 4096, 32
	payload := randomPayload(t, piece*n)
	peer, conns := newWinPeer(len(payload), piece, 2)
	copy(peer.buf, payload[:16*piece])
	s := windowSender(conns, piece, 0)
	runWindowSend(t, s, peer, payload, piece)
	peer.mu.Lock()
	defer peer.mu.Unlock()
	for p := uint32(0); p < n; p++ {
		if p < 16 && peer.frames[p] != 0 {
			t.Fatalf("present piece %d was sent (%d frames)", p, peer.frames[p])
		}
		if peer.probes[p] == 0 {
			t.Fatalf("piece %d not probed without a hint", p)
		}
	}
}

// With a probe hint, only pieces the receiver may hold are probed; an
// all-zero piece in a hole is probed (a hole reads as zeros) and matches.
func TestSendWindow_HintSkipsProbes(t *testing.T) {
	const piece, n = 4096, 32
	payload := randomPayload(t, piece*n)
	for i := 20 * piece; i < 21*piece; i++ {
		payload[i] = 0
	}
	peer, conns := newWinPeer(len(payload), piece, 2)
	copy(peer.buf, payload[:16*piece])
	hint := state.NewBitfield(n)
	for p := 0; p < 16; p++ {
		hint.Set(uint32(p))
	}
	s := windowSender(conns, piece, 0)
	s.injectedHint = hint
	runWindowSend(t, s, peer, payload, piece)
	peer.mu.Lock()
	defer peer.mu.Unlock()
	for p := uint32(0); p < n; p++ {
		switch {
		case p < 16:
			if peer.frames[p] != 0 || peer.probes[p] == 0 {
				t.Fatalf("piece %d: frames=%d probes=%d, want probed and not sent", p, peer.frames[p], peer.probes[p])
			}
		case p == 20:
			if peer.frames[p] != 0 || peer.probes[p] == 0 {
				t.Fatalf("zero piece 20: frames=%d probes=%d, want probed and matched", peer.frames[p], peer.probes[p])
			}
		default:
			if peer.probes[p] != 0 {
				t.Fatalf("piece %d probed %d times; the hint says no data", p, peer.probes[p])
			}
		}
	}
	if got := s.ProbesSent(); got != 17 {
		t.Fatalf("probes sent=%d, want 17", got)
	}
}

// A piece may start only when credit covers every started piece's unsent
// bytes, so two half-sent pieces cannot starve each other.
func TestScheduler_CreditReservation(t *testing.T) {
	blocks := func(p uint32) []chunk.Block {
		return []chunk.Block{
			{Piece: p, Offset: 0, Length: 4, Data: []byte("aaaa")},
			{Piece: p, Offset: 4, Length: 4, Data: []byte("bbbb"), LastInPiece: true},
		}
	}
	s := NewScheduler(state.NewBitfield(2), 2, 12)
	s.EnqueueFile(0, blocks(0))
	s.EnqueueFile(1, blocks(1))
	if b, ok := s.Next(); !ok || b.Piece != 0 {
		t.Fatalf("first block: %+v ok=%v", b, ok)
	}
	// credit 8, piece 0 still needs 4: piece 1 (8) must not start.
	if b, ok := s.Next(); ok {
		t.Fatalf("piece 1 started with credit for only one piece: %+v", b)
	}
	if b, ok := s.nextFromPiece(0); !ok || b.Offset != 4 {
		t.Fatalf("piece 0 continues: %+v ok=%v", b, ok)
	}
	s.releasePiece(0)
	if b, ok := s.Next(); ok {
		t.Fatalf("piece 1 (8) started with credit 4: %+v", b)
	}
	s.MarkHave(0)
	s.AddCredit(8) // the receiver returns piece 0's credit with its have
	if b, ok := s.Next(); !ok || b.Piece != 1 {
		t.Fatalf("piece 1 after piece 0's have: %+v ok=%v", b, ok)
	}
}

// End to end with the real receiver: a fresh transfer gets an exact hint
// (no dest data) and sends no probes; with the hint turned off every piece
// is probed as before. Both arrive intact.
func TestSendWindow_LoopbackHintSkipsProbes(t *testing.T) {
	for _, noHint := range []bool{false, true} {
		psk := bytes.Repeat([]byte("k"), 32)
		srcDir, dstDir := t.TempDir(), t.TempDir()
		pieceSize := int64(256 << 10)
		payload := randomPayload(t, 6*int(pieceSize))
		src := filepath.Join(srcDir, "f.bin")
		if err := os.WriteFile(src, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		recv, cancel, errCh := startLoopbackReceiver(t, dstDir, psk)
		s := NewSender(Config{
			Address:     recv.Addr(),
			PSK:         psk,
			PieceSize:   pieceSize,
			BlockSize:   64 << 10,
			Connections: 2,
			NoProbeHint: noHint,
		})
		ctx, sendCancel := context.WithTimeout(context.Background(), 15*time.Second)
		if _, err := s.Send(ctx, src); err != nil {
			t.Fatal(err)
		}
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
		sendCancel()
		cancel()
		got, err := os.ReadFile(filepath.Join(dstDir, "f.bin"))
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("noHint=%v: roundtrip mismatch err=%v", noHint, err)
		}
		want := int64(0)
		if noHint {
			want = 6
		}
		if p := s.ProbesSent(); p != want {
			t.Fatalf("noHint=%v: probes=%d, want %d", noHint, p, want)
		}
	}
}
