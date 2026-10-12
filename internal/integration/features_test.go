//go:build integration

package integration

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/getter"
	"github.com/os-info/Fetchy/internal/receiver"
	"github.com/os-info/Fetchy/internal/redirect"
	"github.com/os-info/Fetchy/internal/sender"
	"github.com/os-info/Fetchy/internal/transport"
)

func TestEndToEndExclude(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, ".git", "HEAD"), []byte("ref"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "x.tmp"), []byte("tmp"), 0600); err != nil {
		t.Fatal(err)
	}
	keep := createTestFile(t, srcDir, "keep.bin", 32<<10)

	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  dstDir,
		PSK:        testPSK,
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.AcceptOne(ctx) }()

	s := sender.NewSender(sender.Config{
		Address:     recv.Addr(),
		PSK:         testPSK,
		PieceSize:   testPieceSize,
		BlockSize:   testBlockSize,
		Connections: 1,
		Exclude:     []string{".git", "*.tmp"},
	})
	if _, err := s.Send(ctx, srcDir); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	compareFiles(t, keep, filepath.Join(dstDir, "keep.bin"))
	if _, err := os.Stat(filepath.Join(dstDir, "x.tmp")); !os.IsNotExist(err) {
		t.Fatal("excluded tmp arrived")
	}
	if _, err := os.Stat(filepath.Join(dstDir, ".git")); !os.IsNotExist(err) {
		t.Fatal("excluded .git arrived")
	}
}

func TestEndToEndRedirectSend(t *testing.T) {
	srcDir, dstDir := t.TempDir(), t.TempDir()
	src := createTestFile(t, srcDir, "via-front.bin", 64<<10)

	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  dstDir,
		PSK:        testPSK,
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.AcceptOne(ctx) }()

	front, err := redirect.New(redirect.Config{
		Listen:  receiver.ListenSpec{TCP: []int{0}},
		Backend: recv.Addr(),
	})
	if err != nil {
		t.Fatal(err)
	}
	go front.Start(ctx)
	defer front.Close()
	deadline := time.Now().Add(2 * time.Second)
	var addr string
	for time.Now().Before(deadline) {
		addr = front.FirstAddr()
		if addr != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("redirector did not bind")
	}

	s := sender.NewSender(sender.Config{
		Address:     addr,
		PSK:         testPSK,
		PieceSize:   testPieceSize,
		BlockSize:   testBlockSize,
		Connections: 1,
	})
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	compareFiles(t, src, filepath.Join(dstDir, "via-front.bin"))
}

func TestEndToEndDepotGet(t *testing.T) {
	depotDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(depotDir, "win"), 0755); err != nil {
		t.Fatal(err)
	}
	payload := []byte("tool-bytes")
	if err := os.WriteFile(filepath.Join(depotDir, "win", "tool.exe"), payload, 0600); err != nil {
		t.Fatal(err)
	}
	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  t.TempDir(),
		PSK:        testPSK,
		DepotRoot:  depotDir,
		OnDepotSend: func(ctx context.Context, conn transport.Framer, sessionID string, piece, block uint32, absPath string) error {
			s := sender.NewSender(sender.Config{Connections: 1, PieceSize: int64(piece), BlockSize: int64(block)})
			return s.SendOn(ctx, conn, sessionID, piece, block, absPath)
		},
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go recv.Start(ctx)
	time.Sleep(50 * time.Millisecond)

	ents, err := getter.List(ctx, getter.Config{Address: recv.Addr(), PSK: testPSK})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range ents {
		if e.Path == "win/tool.exe" && e.Size == int64(len(payload)) {
			found = true
		}
	}
	if !found {
		t.Fatalf("list %+v", ents)
	}
	out := t.TempDir()
	if err := getter.Get(ctx, getter.Config{Address: recv.Addr(), PSK: testPSK, Output: out}, "win/tool.exe"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "tool.exe"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("got %q err=%v", got, err)
	}
}

func TestEndToEndKillResumePrealloc(t *testing.T) {
	const (
		fileSize  = 4 << 20
		pieceSize = 256 << 10
		blockSize = 16 << 10
	)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	name := "prealloc.bin"
	src := createTestFile(t, srcDir, name, fileSize)

	recv := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  dstDir,
		PSK:        testPSK,
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.AcceptOne(ctx) }()

	sendCtx, sendCancel := context.WithCancel(ctx)
	defer sendCancel()
	var sent atomic.Int64
	s := sender.NewSender(sender.Config{
		Address:     recv.Addr(),
		PSK:         testPSK,
		PieceSize:   pieceSize,
		BlockSize:   blockSize,
		Connections: 1,
		OnProgress: func(bytesSent, _ int64, _ string) {
			sent.Store(bytesSent)
			if bytesSent > 768<<10 {
				sendCancel()
			}
		},
	})
	_, err := s.Send(sendCtx, src)
	if err == nil && !errors.Is(err, context.Canceled) {
		// Send may return canceled or a wrap
	}
	_ = <-errCh

	dest := filepath.Join(dstDir, name)
	f, err := os.OpenFile(dest, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(fileSize); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	recv2 := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  dstDir,
		PSK:        testPSK,
	})
	if err := recv2.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel2()
	errCh2 := make(chan error, 1)
	go func() { errCh2 <- recv2.AcceptOne(ctx2) }()
	s2 := sender.NewSender(sender.Config{
		Address:     recv2.Addr(),
		PSK:         testPSK,
		PieceSize:   pieceSize,
		BlockSize:   blockSize,
		Connections: 1,
	})
	if _, err := s2.Send(ctx2, src); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh2; err != nil {
		t.Fatal(err)
	}
	compareFiles(t, src, dest)
}
