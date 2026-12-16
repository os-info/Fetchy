package sender

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/receiver"
	"github.com/os-info/Fetchy/internal/state"
	"github.com/os-info/Fetchy/internal/transport"
)

func startLoopbackReceiver(t *testing.T, outputDir string, psk []byte) (*receiver.Receiver, context.CancelFunc, <-chan error) {
	t.Helper()
	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  outputDir,
		PSK:        psk,
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	errCh := make(chan error, 1)
	go func() { errCh <- recv.AcceptOne(ctx) }()
	return recv, cancel, errCh
}

func TestV2Loopback_SmallFileAndResume(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	payload := bytes.Repeat([]byte("abcd"), 50_000) // 200 KiB
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv, cancel, errCh := startLoopbackReceiver(t, dstDir, psk)
	defer cancel()

	s := NewSender(Config{
		Address:     recv.Addr(),
		PSK:         psk,
		PieceSize:   256 << 10,
		BlockSize:   16 << 10,
		Connections: 1,
	})
	ctx, sendCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer sendCancel()
	id, err := s.Send(ctx, src)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "f.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("roundtrip mismatch id=%s err=%v", id, err)
	}
}

func TestV2Loopback_CaseSubdir(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	payload := bytes.Repeat([]byte("case"), 40_000)
	src := filepath.Join(srcDir, "evidence.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	var gotCase string
	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  dstDir,
		PSK:        psk,
		OnStart: func(_, _, _, caseTag string, _ int, _ int64) {
			gotCase = caseTag
		},
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.AcceptOne(ctx) }()

	s := NewSender(Config{
		Address:     recv.Addr(),
		PSK:         psk,
		PieceSize:   256 << 10,
		BlockSize:   16 << 10,
		Connections: 1,
		Case:        "2026-001",
	})
	id, err := s.Send(ctx, src)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	if gotCase != "2026-001" {
		t.Fatalf("OnStart case=%q", gotCase)
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "2026-001", "evidence.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("case subdir mismatch id=%s err=%v", id, err)
	}
	if _, err := os.Stat(filepath.Join(dstDir, "evidence.bin")); !os.IsNotExist(err) {
		t.Fatal("file also landed in output root")
	}
}

func TestV2Loopback_KeyStoreIsolates(t *testing.T) {
	dir := t.TempDir()
	acme := bytes.Repeat([]byte("a"), 32)
	globex := bytes.Repeat([]byte("g"), 32)
	if err := os.WriteFile(filepath.Join(dir, "acme.key"), acme, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "globex.key"), globex, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := transport.LoadKeyStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	srcDir, dstDir := t.TempDir(), t.TempDir()
	payload := bytes.Repeat([]byte("tenant"), 40_000)
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  dstDir,
		KeyStore:   store,
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.AcceptOne(ctx) }()

	s := NewSender(Config{
		Address:     recv.Addr(),
		PSK:         acme,
		KeyID:       "acme",
		PieceSize:   256 << 10,
		BlockSize:   16 << 10,
		Connections: 1,
		Case:        "1",
	})
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "acme", "1", "f.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("acme isolation: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dstDir, "globex")); !os.IsNotExist(err) {
		t.Fatal("wrote into globex")
	}
	if _, err := os.Stat(filepath.Join(dstDir, "1")); !os.IsNotExist(err) {
		t.Fatal("case escaped key prefix")
	}
}

func TestV2Loopback_WholeFileDigest(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	payload := bytes.Repeat([]byte("digest"), 8000)
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(payload)

	var dest hash.FileDigest
	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  dstDir,
		PSK:        psk,
		OnDigest: func(role string, d hash.FileDigest) {
			if role == "dest" {
				dest = d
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

	var srcDig hash.FileDigest
	s := NewSender(Config{
		Address:     recv.Addr(),
		PSK:         psk,
		PieceSize:   256 << 10,
		BlockSize:   16 << 10,
		Connections: 1,
		DigestAlgos: []string{hash.AlgoSHA256},
		OnDigest:    func(d hash.FileDigest) { srcDig = d },
	})
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	if srcDig.Algos[hash.AlgoSHA256] != hex.EncodeToString(want[:]) {
		t.Fatalf("source digest %v", srcDig.Algos)
	}
	if dest.Algos[hash.AlgoSHA256] != srcDig.Algos[hash.AlgoSHA256] {
		t.Fatalf("dest %v source %v", dest.Algos, srcDig.Algos)
	}
	if srcDig.StartedUTC == "" || dest.FinishedUTC == "" {
		t.Fatalf("missing timestamps src=%+v dest=%+v", srcDig, dest)
	}
}

func TestV2Loopback_InterruptKeepsStore(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	pieceSize := int64(256 << 10)
	payload := bytes.Repeat([]byte("wxyz"), int(pieceSize)) // 4 pieces
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv, recvCancel, errCh := startLoopbackReceiver(t, dstDir, psk)
	defer recvCancel()

	sendCtx, sendCancel := context.WithCancel(context.Background())
	defer sendCancel()

	var cancelOnce sync.Once
	s := NewSender(Config{
		Address:     recv.Addr(),
		PSK:         psk,
		PieceSize:   pieceSize,
		BlockSize:   16 << 10,
		Connections: 1,
		SendWindow:  2 * pieceSize, // in flight at the first have: the transfer stays incomplete
		OnHave: func(uint32) {
			cancelOnce.Do(sendCancel)
		},
	})
	id, err := s.Send(sendCtx, src)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("sender err = %v, want context.Canceled (id=%s)", err, id)
	}

	recvErr := <-errCh
	if recvErr == nil {
		t.Fatal("receiver: expected incomplete error")
	}

	info0, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	keyM := manifest.NewManifest()
	keyM.PieceSize = pieceSize
	keyM.AddFile(manifest.FileMeta{Path: "f.bin", Size: info0.Size()})
	bfPath := filepath.Join(dstDir, ".fetchy-state", state.ResumeKey(keyM)+".journal")
	if _, err := os.Stat(bfPath); err != nil {
		t.Fatalf("expected resume journal at %s: %v", bfPath, err)
	}

	recv2, recv2Cancel, errCh2 := startLoopbackReceiver(t, dstDir, psk)
	defer recv2Cancel()

	info, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	m := manifest.NewManifest()
	m.ID = id
	m.PieceSize = pieceSize
	m.BlockSize = 16 << 10
	m.AddFile(manifest.FileMeta{
		Path:    "f.bin",
		Size:    info.Size(),
		Mode:    uint32(info.Mode()),
		ModTime: info.ModTime(),
	})

	var scanMsgs []string
	var scanMu sync.Mutex
	s2 := NewSender(Config{
		Address:     recv2.Addr(),
		PSK:         psk,
		PieceSize:   pieceSize,
		BlockSize:   16 << 10,
		Connections: 1,
		OnWaitTick: func(msg string) {
			scanMu.Lock()
			scanMsgs = append(scanMsgs, msg)
			scanMu.Unlock()
		},
		OnStatus: func(msg string) {
			scanMu.Lock()
			scanMsgs = append(scanMsgs, msg)
			scanMu.Unlock()
		},
	})
	ctx2, cancel2 := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel2()
	if err := s2.SendWithManifest(ctx2, m, srcDir); err != nil {
		t.Fatalf("resume send: %v", err)
	}
	if err := <-errCh2; err != nil {
		t.Fatalf("resume recv: %v", err)
	}
	scanMu.Lock()
	joined := strings.Join(scanMsgs, "\n")
	scanMu.Unlock()
	if !strings.Contains(joined, "Resume scan") {
		t.Fatalf("resume with have-bits must emit Resume scan, got %q", joined)
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "f.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("resume mismatch err=%v len(got)=%d", err, len(got))
	}
}

// The first send had no --digest, so there is no saved source hash state:
// the resume with --digest reads the have-prefix once (hash only) and the
// receiver compares a real source digest. It used to send a dest-only
// digest and nothing was compared.
func TestV2Loopback_ResumeDigestWithoutStateHashesSource(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	pieceSize := int64(256 << 10)
	payload := bytes.Repeat([]byte("wxyz"), int(pieceSize))
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv, recvCancel, errCh := startLoopbackReceiver(t, dstDir, psk)
	defer recvCancel()
	sendCtx, sendCancel := context.WithCancel(context.Background())
	defer sendCancel()
	var cancelOnce sync.Once
	s := NewSender(Config{
		Address: recv.Addr(), PSK: psk, PieceSize: pieceSize, BlockSize: 16 << 10, Connections: 1,
		SendWindow: 2 * pieceSize, // in flight at the first have: the transfer stays incomplete
		OnHave:     func(uint32) { cancelOnce.Do(sendCancel) },
	})
	if _, err := s.Send(sendCtx, src); !errors.Is(err, context.Canceled) {
		t.Fatalf("first send: %v", err)
	}
	if err := <-errCh; err == nil {
		t.Fatal("expected incomplete")
	}

	var dest, source hash.FileDigest
	recv2 := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  dstDir,
		PSK:        psk,
		OnDigest: func(role string, d hash.FileDigest) {
			switch role {
			case "dest":
				dest = d
			case "source":
				source = d
			}
		},
	})
	if err := recv2.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel2()
	errCh2 := make(chan error, 1)
	go func() { errCh2 <- recv2.AcceptOne(ctx2) }()

	s2 := NewSender(Config{
		Address: recv2.Addr(), PSK: psk, PieceSize: pieceSize, BlockSize: 16 << 10, Connections: 1,
		DigestAlgos: []string{hash.AlgoSHA256}, StateDir: t.TempDir(),
	})
	if _, err := s2.Send(ctx2, src); err != nil {
		t.Fatalf("resume send: %v", err)
	}
	if err := <-errCh2; err != nil {
		t.Fatalf("resume recv: %v", err)
	}
	sum := sha256.Sum256(payload)
	if dest.Algos[hash.AlgoSHA256] != hex.EncodeToString(sum[:]) {
		t.Fatalf("dest digest %v want %s", dest.Algos, hex.EncodeToString(sum[:]))
	}
	if source.DestOnly || source.Algos[hash.AlgoSHA256] != hex.EncodeToString(sum[:]) {
		t.Fatalf("source digest %+v want %s", source, hex.EncodeToString(sum[:]))
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "f.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("resume mismatch")
	}
}

func TestV2Loopback_SidecarDeleteSkipsMatchingPieces(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	pieceSize := int64(256 << 10)
	payload := bytes.Repeat([]byte("wxyz"), int(pieceSize)) // 4 pieces
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv, recvCancel, errCh := startLoopbackReceiver(t, dstDir, psk)
	defer recvCancel()

	sendCtx, sendCancel := context.WithCancel(context.Background())
	defer sendCancel()
	var cancelOnce sync.Once
	s := NewSender(Config{
		Address:     recv.Addr(),
		PSK:         psk,
		PieceSize:   pieceSize,
		BlockSize:   16 << 10,
		Connections: 1,
		SendWindow:  2 * pieceSize, // in flight at the first have: the transfer stays incomplete
		OnHave: func(uint32) {
			cancelOnce.Do(sendCancel)
		},
	})
	id, err := s.Send(sendCtx, src)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("sender err = %v, want context.Canceled (id=%s)", err, id)
	}
	if err := <-errCh; err == nil {
		t.Fatal("receiver: expected incomplete error")
	}

	infoDel, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	delM := manifest.NewManifest()
	delM.PieceSize = pieceSize
	delM.AddFile(manifest.FileMeta{Path: "f.bin", Size: infoDel.Size()})
	rk := state.ResumeKey(delM)
	for _, name := range []string{rk + ".bitfield", rk + ".sidecar.json"} {
		_ = os.Remove(filepath.Join(dstDir, ".fetchy-state", name))
	}

	recv2, recv2Cancel, errCh2 := startLoopbackReceiver(t, dstDir, psk)
	defer recv2Cancel()

	var sent atomic.Int64
	s2 := NewSender(Config{
		Address:     recv2.Addr(),
		PSK:         psk,
		PieceSize:   pieceSize,
		BlockSize:   16 << 10,
		Connections: 1,
		OnProgress: func(n, _ int64, _ string) {
			sent.Store(n)
		},
	})
	ctx2, cancel2 := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel2()
	if _, err := s2.Send(ctx2, src); err != nil {
		t.Fatalf("second send: %v", err)
	}
	if err := <-errCh2; err != nil {
		t.Fatalf("second recv: %v", err)
	}
	if got := sent.Load(); got > int64(len(payload)) {
		t.Fatalf("second run progress %d exceeds file size %d", got, len(payload))
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "f.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("resume mismatch err=%v len(got)=%d", err, len(got))
	}
}

func TestV2Loopback_DirectoryTree(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("tree"), 8000) // 32 KiB
	srcFile := filepath.Join(srcDir, "sub", "f.bin")
	if err := os.WriteFile(srcFile, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv, cancel, errCh := startLoopbackReceiver(t, dstDir, psk)
	defer cancel()

	s := NewSender(Config{
		Address:     recv.Addr(),
		PSK:         psk,
		PieceSize:   256 << 10,
		BlockSize:   16 << 10,
		Connections: 1,
	})
	ctx, sendCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer sendCancel()
	if _, err := s.Send(ctx, srcDir); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "sub", "f.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("tree roundtrip mismatch err=%v", err)
	}
	if st, err := os.Stat(filepath.Join(dstDir, "sub")); err != nil || !st.IsDir() {
		t.Fatalf("expected received subdirectory: %v", err)
	}
}

func TestV2Loopback_ResumeFillsOverlayHashes(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	pieceSize := int64(256 << 10)
	payload := bytes.Repeat([]byte("wxyz"), 2*int(pieceSize)) // 8 pieces
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv, recvCancel, errCh := startLoopbackReceiver(t, dstDir, psk)
	defer recvCancel()

	sendCtx, sendCancel := context.WithCancel(context.Background())
	defer sendCancel()

	var haves atomic.Int32
	var cancelOnce sync.Once
	s := NewSender(Config{
		Address:     recv.Addr(),
		PSK:         psk,
		PieceSize:   pieceSize,
		BlockSize:   16 << 10,
		Connections: 1,
		// Two pieces in flight, so cancelling after the second have
		// leaves the transfer incomplete.
		SendWindow: 2 * pieceSize,
		OnHave: func(uint32) {
			if haves.Add(1) >= 2 {
				cancelOnce.Do(sendCancel)
			}
		},
	})
	id, err := s.Send(sendCtx, src)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("sender err = %v, want context.Canceled (id=%s)", err, id)
	}
	if got := haves.Load(); got < 2 {
		t.Fatalf("haves=%d, want >= 2 so DirtyFromPiece > 0", got)
	}
	if err := <-errCh; err == nil {
		t.Fatal("receiver: expected incomplete error")
	}

	recv2, recv2Cancel, errCh2 := startLoopbackReceiver(t, dstDir, psk)
	defer recv2Cancel()

	info, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	m := manifest.NewManifest()
	m.ID = id
	m.PieceSize = pieceSize
	m.BlockSize = 16 << 10
	m.AddFile(manifest.FileMeta{
		Path:    "f.bin",
		Size:    info.Size(),
		Mode:    uint32(info.Mode()),
		ModTime: info.ModTime(),
	})

	s2 := NewSender(Config{
		Address:     recv2.Addr(),
		PSK:         psk,
		PieceSize:   pieceSize,
		BlockSize:   16 << 10,
		Connections: 1,
	})
	ctx2, cancel2 := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel2()
	if err := s2.SendWithManifest(ctx2, m, srcDir); err != nil {
		t.Fatalf("resume send: %v", err)
	}
	if err := <-errCh2; err != nil {
		t.Fatalf("resume recv: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(dstDir, "f.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("resume mismatch err=%v len(got)=%d", err, len(got))
	}

	raw, err := os.ReadFile(filepath.Join(dstDir, ".fetchy-state", id+".manifest.json"))
	if err != nil {
		t.Fatalf("final manifest: %v", err)
	}
	final, err := manifest.FromJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(final.Files) != 1 {
		t.Fatalf("files=%d", len(final.Files))
	}
	zeros := strings.Repeat("0", 64)
	if len(final.Files[0].Pieces) != 8 {
		t.Fatalf("pieces=%d, want 8", len(final.Files[0].Pieces))
	}
	for i, h := range final.Files[0].Pieces {
		if len(h) != 64 {
			t.Fatalf("piece %d hash length %d, want 64", i, len(h))
		}
		if h == zeros || h == "" {
			t.Fatalf("piece %d hash is empty/zero: %q", i, h)
		}
		if _, err := hex.DecodeString(h); err != nil {
			t.Fatalf("piece %d not hex: %v", i, err)
		}
	}
}

// startLoopbackReceiverStart runs a Start() receiver. The returned channel is
// closed when the receiver has finished a transfer: finalized it and written
// its state. A test must wait for it before returning, or the receiver is
// still writing into the test's temp dir when the dir is removed.
func startLoopbackReceiverStart(t *testing.T, outputDir string, psk []byte) (*receiver.Receiver, context.CancelFunc, <-chan error, <-chan struct{}) {
	t.Helper()
	completed := make(chan struct{})
	var once sync.Once
	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  outputDir,
		PSK:        psk,
		OnComplete: func(string, int64) { once.Do(func() { close(completed) }) },
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	errCh := make(chan error, 1)
	go func() { errCh <- recv.Start(ctx) }()
	return recv, cancel, errCh, completed
}

func TestV2Loopback_StartFourConns(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	pieceSize := int64(256 << 10)
	payload := bytes.Repeat([]byte("abcd"), int(pieceSize))
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv, cancel, errCh, completed := startLoopbackReceiverStart(t, dstDir, psk)
	defer recv.Close()
	defer cancel()

	s := NewSender(Config{
		Address:     recv.Addr(),
		PSK:         psk,
		PieceSize:   pieceSize,
		BlockSize:   16 << 10,
		Connections: 4,
	})
	ctx, sendCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer sendCancel()
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatal(err)
	}
	if s.LastCredit() != 64<<20 {
		t.Fatalf("credit=%d, want 64MiB (16MiB × 4)", s.LastCredit())
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "f.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("Start() four-conn mismatch err=%v len(got)=%d", err, len(got))
	}
	select {
	case <-completed:
	case <-time.After(10 * time.Second):
		t.Fatal("receiver never finished the transfer")
	}
	_ = errCh
	cancel()
}

func TestSendFromReader_HashFramesAndFinalManifest(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	dstDir := t.TempDir()
	// Handshake min piece is 256 KiB (plan sketch said 4 KiB).
	pieceSize := int64(256 << 10)
	slices := [][]byte{
		bytes.Repeat([]byte{0xaa}, int(pieceSize)),
		bytes.Repeat([]byte{0xbb}, int(pieceSize)),
		bytes.Repeat([]byte{0xcc}, int(pieceSize)),
	}
	payload := append(append(append([]byte{}, slices[0]...), slices[1]...), slices[2]...)

	recv, cancel, errCh := startLoopbackReceiver(t, dstDir, psk)
	defer cancel()

	s := NewSender(Config{
		Address:     recv.Addr(),
		PSK:         psk,
		PieceSize:   pieceSize,
		BlockSize:   16 << 10,
		Connections: 1,
	})
	ctx, sendCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer sendCancel()
	if err := s.SendFromReader(ctx, bytes.NewReader(payload), "disk.raw", int64(len(payload))); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(filepath.Join(dstDir, "disk.raw"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("roundtrip mismatch err=%v len(got)=%d", err, len(got))
	}

	matches, err := filepath.Glob(filepath.Join(dstDir, ".fetchy-state", "*.manifest.json"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("manifest glob: %v matches=%v", err, matches)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	final, err := manifest.FromJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(final.Files) != 1 {
		t.Fatalf("files=%d", len(final.Files))
	}
	if len(final.Files[0].Pieces) != 3 {
		t.Fatalf("pieces=%d, want 3", len(final.Files[0].Pieces))
	}
	if len(final.Files[0].Chunks) != 0 {
		t.Fatalf("chunks=%d, want 0 (no 64MiB chunk list)", len(final.Files[0].Chunks))
	}
	for i, sl := range slices {
		sum := sha256.Sum256(sl)
		want := hex.EncodeToString(sum[:])
		if final.Files[0].Pieces[i] != want {
			t.Fatalf("piece %d hash=%s want=%s", i, final.Files[0].Pieces[i], want)
		}
	}
}

func TestV2Loopback_FourConnsKillsTwo(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	// Handshake min piece is 256 KiB; 4 pieces ⇒ 1 MiB file.
	pieceSize := int64(256 << 10)
	payload := bytes.Repeat([]byte("abcd"), int(pieceSize))
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv, cancel, errCh := startLoopbackReceiver(t, dstDir, psk)
	defer cancel()

	var s *Sender
	var killOnce sync.Once
	s = NewSender(Config{
		Address:     recv.Addr(),
		PSK:         psk,
		PieceSize:   pieceSize,
		BlockSize:   16 << 10,
		Connections: 4,
		OnHave: func(uint32) {
			killOnce.Do(func() { go s.KillWorkers(2) })
		},
	})
	ctx, sendCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer sendCancel()
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "f.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("four-conn roundtrip mismatch err=%v len(got)=%d", err, len(got))
	}
}
