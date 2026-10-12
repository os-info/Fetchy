//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/receiver"
	"github.com/os-info/Fetchy/internal/sender"
	"github.com/os-info/Fetchy/internal/state"
	"github.com/os-info/Fetchy/internal/verify"
)

func TestV2InterruptDeleteSidecarResume(t *testing.T) {
	const (
		fileSize  = 8 << 20
		pieceSize = 1 << 20
		blockSize = 256 << 10
	)
	senderDir := t.TempDir()
	receiverDir := t.TempDir()
	name := "resume.bin"
	src := createTestFile(t, senderDir, name, fileSize)

	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  receiverDir,
		PSK:        testPSK,
	})
	if err := recv.Listen(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.AcceptOne(ctx) }()

	sendCtx, sendCancel := context.WithCancel(ctx)
	defer sendCancel()
	var (
		cancelOnce sync.Once
		sent       atomic.Int64
		haves      atomic.Int32
	)
	s := sender.NewSender(sender.Config{
		Address:     recv.Addr(),
		PSK:         testPSK,
		PieceSize:   pieceSize,
		BlockSize:   blockSize,
		Connections: 2,
		OnProgress: func(bytesSent, _ int64, _ string) {
			sent.Store(bytesSent)
			if bytesSent > 3<<20 && haves.Load() > 0 {
				cancelOnce.Do(sendCancel)
			}
		},
		OnHave: func(uint32) {
			haves.Add(1)
			if sent.Load() > 3<<20 {
				cancelOnce.Do(sendCancel)
			}
		},
	})
	id, err := s.Send(sendCtx, src)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("sender err = %v, want context.Canceled (id=%s)", err, id)
	}
	if recvErr := <-errCh; recvErr == nil {
		t.Fatal("receiver: expected incomplete error after interrupt")
	}

	info, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	m := manifest.NewManifest()
	m.ID = id
	m.PieceSize = pieceSize
	m.BlockSize = blockSize
	m.AddFile(manifest.FileMeta{
		Path: name,
		Size: info.Size(),
		Mode: uint32(info.Mode()),
	})
	srcHashes := pieceHashesFromFile(t, src, pieceSize, m.TotalPieces)
	bf, err := state.Reconstruct(receiverDir, m, srcHashes, 0)
	if err != nil {
		t.Fatalf("reconstruct after interrupt: %v", err)
	}
	if bf.Count() == 0 {
		t.Fatal("reconstruct after interrupt: expected have-bits for finished pieces")
	}
	haveBefore := bf.Count()

	stateDir := filepath.Join(receiverDir, ".fetchy-state")
	rk := state.ResumeKey(m)
	if err := os.Remove(filepath.Join(stateDir, rk+".bitfield")); err != nil && !os.IsNotExist(err) {
		t.Fatalf("delete bitfield: %v", err)
	}
	if err := os.Remove(filepath.Join(stateDir, rk+".sidecar.json")); err != nil && !os.IsNotExist(err) {
		t.Fatalf("delete sidecar: %v", err)
	}

	bf2, err := state.Reconstruct(receiverDir, m, srcHashes, 0)
	if err != nil {
		t.Fatalf("reconstruct after sidecar delete: %v", err)
	}
	if bf2.Count() == 0 {
		t.Fatal("reconstruct after sidecar delete: expected have-bits for finished pieces whose bytes still match")
	}
	if bf2.Count() != haveBefore {
		t.Fatalf("reconstruct bits changed after sidecar delete: got %d want %d", bf2.Count(), haveBefore)
	}

	recv2 := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  receiverDir,
		PSK:        testPSK,
	})
	if err := recv2.Listen(); err != nil {
		t.Fatalf("listen resume: %v", err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel2()
	errCh2 := make(chan error, 1)
	go func() { errCh2 <- recv2.AcceptOne(ctx2) }()

	var resumeSent atomic.Int64
	s2 := sender.NewSender(sender.Config{
		Address:     recv2.Addr(),
		PSK:         testPSK,
		PieceSize:   pieceSize,
		BlockSize:   blockSize,
		Connections: 2,
		OnProgress: func(bytesSent, _ int64, _ string) {
			resumeSent.Store(bytesSent)
		},
	})
	if _, err := s2.Send(ctx2, src); err != nil {
		t.Fatalf("second send: %v", err)
	}
	if err := <-errCh2; err != nil {
		t.Fatalf("second receive: %v", err)
	}
	// Progress includes dest have-bits (seedProgress). A full fileSize here
	// is expected after a successful resume; dest hash is the check.

	want, err := hashFile(src)
	if err != nil {
		t.Fatal(err)
	}
	got, err := hashFile(filepath.Join(receiverDir, name))
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("sha256 mismatch after resume: got %s want %s", got, want)
	}
}

func TestV2FourConnsKillTwo(t *testing.T) {
	const (
		fileSize  = 32 << 20
		pieceSize = 1 << 20
		blockSize = 256 << 10
	)
	senderDir := t.TempDir()
	receiverDir := t.TempDir()
	name := "four.bin"
	src := createTestFile(t, senderDir, name, fileSize)

	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  receiverDir,
		PSK:        testPSK,
	})
	if err := recv.Listen(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.AcceptOne(ctx) }()

	var s *sender.Sender
	var killOnce sync.Once
	s = sender.NewSender(sender.Config{
		Address:     recv.Addr(),
		PSK:         testPSK,
		PieceSize:   pieceSize,
		BlockSize:   blockSize,
		Connections: 4,
		OnHave: func(uint32) {
			killOnce.Do(func() { go s.KillWorkers(2) })
		},
	})
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatalf("send: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("receive: %v", err)
	}

	v := verifierFromPersisted(t, receiverDir)
	results, err := v.Verify()
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if results.FilesOK != 1 {
		t.Errorf("expected 1 file OK, got %d", results.FilesOK)
	}
	if results.FilesCorrupt != 0 {
		t.Errorf("expected 0 corrupt files, got %d", results.FilesCorrupt)
	}
	if !filesEqual(src, filepath.Join(receiverDir, name)) {
		t.Fatal("destination bytes do not match source")
	}
}

func pieceHashesFromFile(t *testing.T, path string, pieceSize int64, n int) [][32]byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	hashes := make([][32]byte, n)
	for i := 0; i < n; i++ {
		buf := make([]byte, pieceSize)
		nr, err := io.ReadFull(f, buf)
		if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
			t.Fatalf("read piece %d: %v", i, err)
		}
		if nr == 0 {
			break
		}
		hashes[i] = sha256.Sum256(buf[:nr])
	}
	return hashes
}

func verifierFromPersisted(t *testing.T, dir string) *verify.Verifier {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, ".fetchy-state", "*.manifest.json"))
	if err != nil || len(matches) == 0 {
		t.Fatalf("persisted manifest: %v matches=%v", err, matches)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.FromJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	fillChunksFromPieces(m)
	return verify.NewVerifier(m, dir)
}

func fillChunksFromPieces(m *manifest.Manifest) {
	if m == nil {
		return
	}
	for i := range m.Files {
		f := &m.Files[i]
		if len(f.Pieces) == 0 {
			continue
		}
		f.Chunks = make([]manifest.ChunkMeta, len(f.Pieces))
		for j, h := range f.Pieces {
			off := int64(j) * m.PieceSize
			size := m.PieceSize
			if off+size > f.Size {
				size = f.Size - off
			}
			if size < 0 {
				size = 0
			}
			f.Chunks[j] = manifest.ChunkMeta{Index: j, Offset: off, Size: size, Hash: h}
		}
	}
}
