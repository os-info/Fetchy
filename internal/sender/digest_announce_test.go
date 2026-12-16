package sender

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/receiver"
	"github.com/os-info/Fetchy/internal/state"
)

// A --digest sender announces its algorithms in the manifest, so the receiver
// can refuse to finalize if the digests never arrive; the digests do arrive
// and are verified end to end.
func TestSend_AnnouncesDigestAlgosAndVerifies(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	payload := bytes.Repeat([]byte("abcd"), 50_000)
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var source hash.FileDigest
	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  dstDir,
		PSK:        psk,
		OnDigest: func(role string, d hash.FileDigest) {
			if role == "source" {
				mu.Lock()
				source = d
				mu.Unlock()
			}
		},
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.AcceptOne(ctx) }()

	s := NewSender(Config{
		Address: recv.Addr(), PSK: psk, PieceSize: 256 << 10, BlockSize: 16 << 10, Connections: 1,
		DigestAlgos: []string{hash.AlgoSHA256},
	})
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatalf("send: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("recv: %v", err)
	}
	sum := sha256.Sum256(payload)
	mu.Lock()
	defer mu.Unlock()
	if source.Algos[hash.AlgoSHA256] != hex.EncodeToString(sum[:]) {
		t.Fatalf("receiver verified source digest %v, want %x", source.Algos, sum)
	}
	// The announcement is what the receiver enforced.
	matches, _ := filepath.Glob(filepath.Join(dstDir, ".fetchy-state", "*.manifest.json"))
	if len(matches) != 1 {
		t.Fatalf("final manifests: %v", matches)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		DigestAlgos []string `json:"digest_algos"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.DigestAlgos) != 1 || m.DigestAlgos[0] != hash.AlgoSHA256 {
		t.Fatalf("manifest digest_algos = %v", m.DigestAlgos)
	}
}

// A redial that finds every piece already on the receiver used to fall back
// to "hash dest only", losing the source digest the first connection already
// computed. The hash state kept in this Send delivers it without a re-read.
func TestStreamReader_RedialDeliversKeptSourceDigest(t *testing.T) {
	payload := []byte("abcdefgh")
	sum := sha256.Sum256(payload)

	m := twoPieceManifest()
	bf := state.NewBitfield(2)
	bf.Set(0)
	bf.Set(1)
	s := &Sender{config: Config{DigestAlgos: []string{hash.AlgoSHA256}, OnWaitTick: func(string) {}}}
	h, _ := hash.NewFileHasher(s.config.DigestAlgos)
	_, _ = h.Write(payload) // the first connection hashed the source completely
	st, _ := h.State()
	s.keepSourceState(memSourceIdent("f").key, st)
	x := &v2xfer{s: s, m: m, sched: NewScheduler(bf, 2, 4<<20), pieces: make(map[uint32]*pieceSend)}
	x.seedProgress()

	cr := &countReadSeeker{r: bytes.NewReader(payload)}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := x.streamReader(ctx, cr, 8, 4, 4, 0, "f"); err != nil {
		t.Fatal(err)
	}
	if cr.n != 0 {
		t.Fatalf("read %d source bytes, want 0", cr.n)
	}
	if len(x.digests) != 1 || x.digests[0].DestOnly || x.digests[0].Algos[hash.AlgoSHA256] != hex.EncodeToString(sum[:]) {
		t.Fatalf("want the kept source digest, got %+v", x.digests)
	}

	// A new Send starts clean: nothing from the last one is reused.
	s.resetSourceState()
	if _, ok := s.memSourceState(memSourceIdent("f").key); ok {
		t.Fatal("state survived reset")
	}
}

type countReadSeeker struct {
	r io.ReadSeeker
	n int64
}

func (c *countReadSeeker) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *countReadSeeker) Seek(off int64, whence int) (int64, error) { return c.r.Seek(off, whence) }
