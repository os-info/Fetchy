package sender

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/chunk"
	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/ratelimit"
	"github.com/os-info/Fetchy/internal/receiver"
)

func randBytes(t testing.TB, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func textBytes(n int) []byte {
	var b bytes.Buffer
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "%08d 2026-12-14T10:00:00Z sshd[%d]: session opened for user evidence\n", i, i%977)
	}
	return b.Bytes()[:n]
}

// wireData builds test payloads: compressible text, random, all zeros, and
// a mix that rotates text, random and zero 64 KiB stretches.
func wireData(t testing.TB, kind string, n int) []byte {
	switch kind {
	case "text":
		return textBytes(n)
	case "random":
		return randBytes(t, n)
	case "zeros":
		return make([]byte, n)
	case "mixed":
		out := make([]byte, 0, n)
		for i := 0; len(out) < n; i++ {
			switch i % 3 {
			case 0:
				out = append(out, textBytes(64<<10)...)
			case 1:
				out = append(out, randBytes(t, 64<<10)...)
			default:
				out = append(out, make([]byte, 64<<10)...)
			}
		}
		return out[:n]
	}
	t.Fatalf("unknown kind %s", kind)
	return nil
}

type wireResult struct {
	sender  *Sender
	dest    []byte
	digest  hash.FileDigest
	pieces  []string
	elapsed time.Duration
}

// runWire sends payload through a real receiver over loopback TCP and
// returns what landed: dest bytes, the receiver's whole-file digest and
// the piece hashes it wrote into its final manifest.
func runWire(t *testing.T, payload []byte, pieceSize, blockSize int64, cfg Config) wireResult {
	t.Helper()
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	completed := make(chan struct{})
	var once sync.Once
	var mu sync.Mutex
	var dest hash.FileDigest
	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  dstDir,
		PSK:        psk,
		OnComplete: func(string, int64) { once.Do(func() { close(completed) }) },
		OnDigest: func(role string, d hash.FileDigest) {
			if role == "dest" {
				mu.Lock()
				dest = d
				mu.Unlock()
			}
		},
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = recv.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	go func() { _ = recv.Start(ctx) }()

	cfg.Address, cfg.PSK = recv.Addr(), psk
	cfg.PieceSize, cfg.BlockSize = pieceSize, blockSize
	cfg.DigestAlgos = []string{hash.AlgoSHA256}
	s := NewSender(cfg)
	start := time.Now()
	id, err := s.Send(ctx, src)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-completed:
	case <-time.After(20 * time.Second):
		t.Fatal("receiver never completed")
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "f.bin"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dstDir, ".fetchy-state", id+".manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fm manifest.Manifest
	if err := json.Unmarshal(raw, &fm); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	return wireResult{sender: s, dest: got, digest: dest, pieces: fm.Files[0].Pieces, elapsed: elapsed}
}

// checkEvidence asserts the receiver's piece hashes and final digest are
// the SHA-256 of the original bytes.
func checkEvidence(t *testing.T, r wireResult, payload []byte, pieceSize int) {
	t.Helper()
	if !bytes.Equal(r.dest, payload) {
		t.Fatal("dest bytes differ from source")
	}
	whole := sha256.Sum256(payload)
	if r.digest.Algos[hash.AlgoSHA256] != hex.EncodeToString(whole[:]) {
		t.Fatalf("dest digest %v, want %x", r.digest.Algos, whole)
	}
	want := (len(payload) + pieceSize - 1) / pieceSize
	if len(r.pieces) != want {
		t.Fatalf("final manifest has %d piece hashes, want %d", len(r.pieces), want)
	}
	for i := range r.pieces {
		end := (i + 1) * pieceSize
		if end > len(payload) {
			end = len(payload)
		}
		sum := sha256.Sum256(payload[i*pieceSize : end])
		if r.pieces[i] != hex.EncodeToString(sum[:]) {
			t.Fatalf("piece %d hash %s, want %x", i, r.pieces[i], sum)
		}
	}
}

func TestWire_CompressionRoundTrip(t *testing.T) {
	const pieceSize, blockSize = 256 << 10, 64 << 10
	const size = 2<<20 + 12345 // odd tail: last block and piece are short
	for _, kind := range []string{"text", "random", "mixed", "zeros"} {
		for _, opt := range []struct {
			name string
			cfg  Config
		}{
			{"compress", Config{Compress: true, Connections: 4}},
			{"compress+skipzero", Config{Compress: true, SkipZero: true, Connections: 4}},
			{"skipzero", Config{SkipZero: true, Connections: 2}},
		} {
			t.Run(kind+"/"+opt.name, func(t *testing.T) {
				payload := wireData(t, kind, size)
				r := runWire(t, payload, pieceSize, blockSize, opt.cfg)
				checkEvidence(t, r, payload, pieceSize)
				raw, sent := r.sender.WireStats()
				// raw is not compared with size: a piece the receiver already
				// holds (an all-zero piece matches its sparse dest) is
				// acknowledged by the probe and never sent, and under load a
				// piece is now and then sent twice (seen with defaults too).
				switch {
				case kind == "random" && sent != raw:
					t.Fatalf("random data: sent %d, raw %d (should go raw)", sent, raw)
				case kind == "text" && opt.cfg.Compress && sent > raw/2:
					t.Fatalf("text data: sent %d of %d", sent, raw)
				case kind == "zeros" && opt.cfg.SkipZero && sent != 0:
					t.Fatalf("zero data: sent %d block bytes", sent)
				case kind == "mixed" && sent >= raw:
					// every 256 KiB piece holds a zero 64 KiB stretch
					t.Fatalf("mixed data: sent %d of %d", sent, raw)
				}
				if raw > 0 {
					t.Logf("%s/%s: %d block bytes as %d (%.1f%%)", kind, opt.name, raw, sent, 100*float64(sent)/float64(raw))
				}
			})
		}
	}
}

// Default config: the frames are exactly main's FramePiece frames, even for
// blocks that would compress or are all zero.
func TestWire_DefaultFramesUnchanged(t *testing.T) {
	x := &v2xfer{s: NewSender(Config{})}
	ww := x.newWireWriter(nil, nil)
	for _, data := range [][]byte{textBytes(64 << 10), make([]byte, 64<<10), randBytes(t, 64<<10), textBytes(100)} {
		blk := chunk.Block{Piece: 3, Offset: 128 << 10, Length: uint32(len(data)), Data: data}
		typ, payload := ww.encode(blk)
		if typ != protocol.FramePiece {
			t.Fatalf("frame type %d, want FramePiece", typ)
		}
		if !bytes.Equal(payload, protocol.EncodePiece(blk.Piece, blk.Offset, blk.Length, blk.Data)) {
			t.Fatal("payload differs from EncodePiece")
		}
	}
	if raw, sent := x.s.WireStats(); raw != sent {
		t.Fatalf("stats raw %d sent %d", raw, sent)
	}
}

// A default send through a real receiver completes and the receiver grants
// nothing it was not asked for.
func TestWire_DefaultSendNoFeatures(t *testing.T) {
	payload := wireData(t, "mixed", 1<<20)
	r := runWire(t, payload, 256<<10, 64<<10, Config{Connections: 2})
	checkEvidence(t, r, payload, 256<<10)
	if r.sender.features != (protocol.DataFeatures{}) {
		t.Fatalf("features %+v on a default send", r.sender.features)
	}
	if raw, sent := r.sender.WireStats(); raw != sent {
		t.Fatalf("default send changed the wire: raw %d sent %d", raw, sent)
	}
}

// oldReceiverHandshake answers like a receiver from before data features:
// it reads the request and replies with none of the feature fields.
func oldReceiverHandshake(peer *pipeConn, gotReq chan<- []byte) {
	req, err := peer.ReadMessageWithLimit(1 << 20)
	if err != nil {
		close(gotReq)
		return
	}
	gotReq <- req
	resp := map[string]any{
		"type": protocol.MsgHandshakeResponse,
		"payload": map[string]any{
			"protocol_version": protocol.ProtocolVersion,
			"accepted":         true,
			"session_id":       "11111111-2222-3333-4444-555555555555",
			"server_nonce":     strings.Repeat("ab", 32),
			"piece_size":       4 << 20,
			"block_size":       256 << 10,
			"max_connections":  4,
		},
	}
	b, _ := json.Marshal(resp)
	_ = peer.WriteMessage(b)
}

func TestWire_OldReceiverFallsBackWithNote(t *testing.T) {
	var notes []string
	s := NewSender(Config{Compress: true, SkipZero: true, OnStatus: func(m string) { notes = append(notes, m) }})
	a, b := newPipePair()
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()
	gotReq := make(chan []byte, 1)
	go oldReceiverHandshake(b, gotReq)
	if err := s.handshakeOn(a, 4<<20, 256<<10); err != nil {
		t.Fatal(err)
	}
	req := <-gotReq
	// supported_compression is the pre-existing []CompressionType field;
	// encoding/json writes a byte slice as base64, "Ag==" is [2] (lz4).
	if !bytes.Contains(req, []byte(`"supported_compression":"Ag=="`)) || !bytes.Contains(req, []byte(`"zero_blocks":true`)) {
		t.Fatalf("request did not ask for features: %s", req)
	}
	if s.features != (protocol.DataFeatures{}) {
		t.Fatalf("features %+v from an old receiver", s.features)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "--compress") || !strings.Contains(notes[0], "--skip-zero") {
		t.Fatalf("notes = %q", notes)
	}
	// A redial to the same old receiver does not repeat the note.
	a2, b2 := newPipePair()
	defer func() { _ = a2.Close() }()
	defer func() { _ = b2.Close() }()
	go oldReceiverHandshake(b2, make(chan []byte, 1))
	if err := s.handshakeOn(a2, 4<<20, 256<<10); err != nil {
		t.Fatal(err)
	}
	if len(notes) != 1 {
		t.Fatalf("note repeated: %q", notes)
	}
}

// --rate-limit caps the sum of all data connections. Random data so the
// bytes on the wire equal the file size.
func TestWire_RateLimitAggregate(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	const rate = 4 << 20 // 4 MiB/s
	const size = 12 << 20
	payload := wireData(t, "random", size)
	for _, conns := range []int{1, 4, 16} {
		t.Run(fmt.Sprintf("conns=%d", conns), func(t *testing.T) {
			// Fixed cost (handshakes, final hash; large under -race) from an
			// unlimited run of the same send. It may only widen the upper
			// bound; the cap itself is checked without it.
			base := runWire(t, payload, 1<<20, 256<<10, Config{Connections: conns}).elapsed.Seconds()
			lim := ratelimit.NewLimiter(rate, ratelimit.SendBurst(rate))
			r := runWire(t, payload, 1<<20, 256<<10, Config{Connections: conns, Limiter: lim})
			checkEvidence(t, r, payload, 1<<20)
			// The bucket starts full, so the first burst is free.
			want := float64(size-ratelimit.SendBurst(rate)) / rate
			got := r.elapsed.Seconds()
			t.Logf("conns=%d: %.2fs for %d MiB, %.2f MiB/s (cap 4); unlimited run %.2fs", conns, got, size>>20, float64(size)/got/(1<<20), base)
			if got < want*0.9 {
				t.Fatalf("too fast: %.2fs, cap implies >= %.2fs", got, want)
			}
			if got > want*1.15+base {
				t.Fatalf("too slow: %.2fs, want ~%.2fs (+%.2fs fixed cost)", got, want, base)
			}
		})
	}
}

// A rate low enough that one piece takes longer than the piece deadline
// and the idle timeout must still finish: waiting on the limiter is not a
// lost piece, and the writer's keepalive keeps the peer's echo coming.
func TestWire_SlowRateSurvivesDeadlines(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	payload := wireData(t, "random", 512<<10)
	lim := ratelimit.NewLimiter(160<<10, ratelimit.SendBurst(160<<10))
	r := runWire(t, payload, 256<<10, 16<<10, Config{
		Connections:   2,
		Limiter:       lim,
		PieceDeadline: 300 * time.Millisecond,
		IdleTimeout:   900 * time.Millisecond,
	})
	checkEvidence(t, r, payload, 256<<10)
}

// Cancelling the context while writers wait on the limiter ends the send
// promptly.
func TestWire_RateLimitHonorsCancel(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, randBytes(t, 4<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	recv, cancelRecv, recvErr, _ := startLoopbackReceiverStart(t, dstDir, psk)
	defer func() {
		// Stop the receiver before TempDir cleanup removes its output.
		cancelRecv()
		_ = recv.Close()
		select {
		case err := <-recvErr:
			_ = err // Start returns the cancellation; only stopping matters
		case <-time.After(10 * time.Second):
			t.Error("receiver did not stop")
		}
	}()
	s := NewSender(Config{
		Address: recv.Addr(), PSK: psk, PieceSize: 1 << 20, BlockSize: 256 << 10,
		Connections: 4, Limiter: ratelimit.NewLimiter(64<<10, ratelimit.SendBurst(64<<10)),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := s.Send(ctx, src); err == nil {
		t.Fatal("send finished at 64 KiB/s in 1.5 s")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("cancel took %v", d)
	}
}
