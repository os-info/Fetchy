package sender

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/receiver"
)

// countingOpen wraps openSource so a test sees how many source bytes a Send
// reads.
func countingOpen(t *testing.T) *atomic.Int64 {
	t.Helper()
	var n atomic.Int64
	old := openSource
	openSource = func(path string) (io.ReadSeekCloser, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		return &countingFile{File: f, n: &n}, nil
	}
	t.Cleanup(func() { openSource = old })
	return &n
}

type countingFile struct {
	*os.File
	n *atomic.Int64
}

func (c *countingFile) Read(p []byte) (int, error) {
	k, err := c.File.Read(p)
	c.n.Add(int64(k))
	return k, err
}

func saveEveryPiece(t *testing.T) {
	old := snapshotInterval
	snapshotInterval = 0
	t.Cleanup(func() { snapshotInterval = old })
}

type digestRecv struct {
	recv   *receiver.Receiver
	errCh  chan error
	mu     sync.Mutex
	source hash.FileDigest
}

func startDigestRecv(t *testing.T, dst string, psk []byte, timeout time.Duration) *digestRecv {
	t.Helper()
	dr := &digestRecv{errCh: make(chan error, 1)}
	dr.recv = receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0", OutputDir: dst, PSK: psk,
		OnDigest: func(role string, d hash.FileDigest) {
			if role == "source" {
				dr.mu.Lock()
				dr.source = d
				dr.mu.Unlock()
			}
		},
	})
	if err := dr.recv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	t.Cleanup(cancel)
	go func() { dr.errCh <- dr.recv.AcceptOne(ctx) }()
	return dr
}

// sendUntil sends src and cancels after haves pieces were acknowledged.
func sendUntil(t *testing.T, addr string, psk []byte, src, stateDir string, pieceSize int64, haves int32) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var n atomic.Int32
	s := NewSender(Config{
		Address: addr, PSK: psk, PieceSize: pieceSize, BlockSize: 64 << 10, Connections: 1,
		DigestAlgos: []string{hash.AlgoSHA256}, StateDir: stateDir,
		SendWindow: 2 * pieceSize, // keep the send partial when it is cancelled
		OnHave: func(uint32) {
			if n.Add(1) >= haves {
				cancel()
			}
		},
	})
	if _, err := s.Send(ctx, src); !errors.Is(err, context.Canceled) {
		t.Fatalf("partial send: %v", err)
	}
}

// bitfieldCount parses "Receiver bitfield: N/M pieces" from sender status.
func bitfieldCount(msgs []string) int {
	for _, m := range msgs {
		if i := strings.Index(m, "Receiver bitfield: "); i >= 0 {
			rest := m[i+len("Receiver bitfield: "):]
			if j := strings.Index(rest, "/"); j > 0 {
				n, _ := strconv.Atoi(rest[:j])
				return n
			}
		}
	}
	return -1
}

// The resume reads only what the receiver lacks; the whole-file source
// digest still arrives (continued from the saved hash state) and is compared.
// Before, the resume sent a dest-only digest and nothing was compared (and
// before 1.4.3 it re-read the whole prefix).
func TestResume_ReadsOnlyMissingAndDeliversSourceDigest(t *testing.T) {
	saveEveryPiece(t)
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir, stateDir := t.TempDir(), t.TempDir(), t.TempDir()
	const pieceSize = 256 << 10
	payload := make([]byte, 12*pieceSize)
	_, _ = rand.Read(payload)
	src := filepath.Join(srcDir, "img.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	r1 := startDigestRecv(t, dstDir, psk, 20*time.Second)
	sendUntil(t, r1.recv.Addr(), psk, src, stateDir, pieceSize, 6)
	if err := <-r1.errCh; err == nil {
		t.Fatal("first receive should be incomplete")
	}
	if ents, _ := os.ReadDir(stateDir); len(ents) == 0 {
		t.Fatal("no source hash state saved")
	}

	// An abandoned state from long ago: the send start cleans it up.
	touch(t, stateDir, "abandoned.json", 31*24*time.Hour, time.Now())

	read := countingOpen(t)
	r2 := startDigestRecv(t, dstDir, psk, 20*time.Second)
	var mu sync.Mutex
	var status []string
	s2 := NewSender(Config{
		Address: r2.recv.Addr(), PSK: psk, PieceSize: pieceSize, BlockSize: 64 << 10, Connections: 1,
		DigestAlgos: []string{hash.AlgoSHA256}, StateDir: stateDir,
		OnStatus: func(m string) { mu.Lock(); status = append(status, m); mu.Unlock() },
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := s2.Send(ctx, src); err != nil {
		t.Fatalf("resume send: %v", err)
	}
	if err := <-r2.errCh; err != nil {
		t.Fatalf("resume receive: %v", err)
	}
	mu.Lock()
	have := bitfieldCount(status)
	joined := strings.Join(status, "\n")
	mu.Unlock()
	if have < 1 {
		t.Fatalf("receiver held nothing at resume: %q", joined)
	}
	missing := int64(len(payload)) - int64(have)*pieceSize
	if got := read.Load(); got != missing {
		t.Fatalf("resume read %d source bytes; want exactly the %d the receiver lacked (%d pieces held)", got, missing, have)
	}
	if !strings.Contains(joined, "continuing the source hash") {
		t.Fatalf("status %q", joined)
	}
	sum := sha256.Sum256(payload)
	r2.mu.Lock()
	defer r2.mu.Unlock()
	if r2.source.DestOnly || r2.source.Algos[hash.AlgoSHA256] != hex.EncodeToString(sum[:]) {
		t.Fatalf("receiver got source digest %+v, want sha256 %x", r2.source, sum)
	}
	if ents, _ := os.ReadDir(stateDir); len(ents) != 0 {
		t.Fatalf("source hash state not removed after success, or stale state not pruned: %v", ents)
	}
}

// The saved state covers bytes the receiver no longer has (here: a new
// destination). Re-read pieces are checked against the saved piece hashes, so
// a source rewritten under the same size and mtime is refused instead of
// producing a digest of mixed old and new content.
func TestResume_SourceChangedUnderSavedStateFails(t *testing.T) {
	saveEveryPiece(t)
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, stateDir := t.TempDir(), t.TempDir()
	const pieceSize = 256 << 10
	payload := make([]byte, 8*pieceSize)
	_, _ = rand.Read(payload)
	src := filepath.Join(srcDir, "img.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(src)

	r1 := startDigestRecv(t, t.TempDir(), psk, 20*time.Second)
	sendUntil(t, r1.recv.Addr(), psk, src, stateDir, pieceSize, 4)
	if err := <-r1.errCh; err == nil {
		t.Fatal("partial receive should be incomplete")
	}

	payload[10] ^= 0xff // piece 0 changes; size and mtime do not
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(src, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}

	r2 := startDigestRecv(t, t.TempDir(), psk, 20*time.Second)
	s2 := NewSender(Config{
		Address: r2.recv.Addr(), PSK: psk, PieceSize: pieceSize, BlockSize: 64 << 10, Connections: 1,
		DigestAlgos: []string{hash.AlgoSHA256}, StateDir: stateDir,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := s2.Send(ctx, src)
	if !errors.Is(err, errSourceChanged) {
		t.Fatalf("send = %v, want errSourceChanged", err)
	}
	if ents, _ := os.ReadDir(stateDir); len(ents) != 0 {
		t.Fatalf("stale state kept: %v", ents)
	}
}

// A saved state that does not match the source (forged or corrupt, same key)
// gives a wrong source digest; the receiver's whole-file hash of the
// destination catches it and the transfer fails instead of finalizing.
func TestResume_WrongSavedStateFailsAtReceiver(t *testing.T) {
	saveEveryPiece(t)
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir, stateDir := t.TempDir(), t.TempDir(), t.TempDir()
	const pieceSize = 256 << 10
	payload := make([]byte, 8*pieceSize)
	_, _ = rand.Read(payload)
	src := filepath.Join(srcDir, "img.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}
	r1 := startDigestRecv(t, dstDir, psk, 20*time.Second)
	sendUntil(t, r1.recv.Addr(), psk, src, stateDir, pieceSize, 4)
	if err := <-r1.errCh; err == nil {
		t.Fatal("partial receive should be incomplete")
	}

	// Replace the saved hasher with one over different bytes of the same length.
	s := &Sender{config: Config{DigestAlgos: []string{hash.AlgoSHA256}, StateDir: stateDir}}
	id := s.fileSourceIdent(src, pieceSize)
	sh, err := s.openSrcHash(id, int64(len(payload)), pieceSize)
	if err != nil || sh.restored == 0 {
		t.Fatalf("no saved state to forge: %v", err)
	}
	forged, _ := hash.NewFileHasher(s.config.DigestAlgos)
	_, _ = forged.Write(make([]byte, sh.restored))
	fst, _ := forged.State()
	sh.last = &fst
	sh.saved = -1
	sh.save()
	sh.close()

	r2 := startDigestRecv(t, dstDir, psk, 20*time.Second)
	s2 := NewSender(Config{
		Address: r2.recv.Addr(), PSK: psk, PieceSize: pieceSize, BlockSize: 64 << 10, Connections: 1,
		DigestAlgos: []string{hash.AlgoSHA256}, StateDir: stateDir,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _ = s2.Send(ctx, src)
	if err := <-r2.errCh; err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("receiver accepted a wrong source digest: %v", err)
	}
}
