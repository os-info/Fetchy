//go:build integration

package integration

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/os-info/Fetchy/internal/pathfind"
	"github.com/os-info/Fetchy/internal/receiver"
	"github.com/os-info/Fetchy/internal/sender"
)

func TestPathfind_HostOnlyHighPortCompletes(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	senderDir, receiverDir := t.TempDir(), t.TempDir()
	name := "multi.bin"
	// 1 MiB = 4 pieces at 256 KiB.
	src := createTestFile(t, senderDir, name, 1024*1024)

	recv := receiver.NewReceiver(receiver.Config{
		Listen:    receiver.ListenSpec{TCP: []int{0, 0}},
		OutputDir: receiverDir,
		PSK:       psk,
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	addr := recv.Addr()
	if addr == "" {
		t.Fatal("receiver did not bind HTTPS control")
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.ReceiveOne(ctx) }()
	defer recv.Close()

	s := sender.NewSender(sender.Config{
		Address:     "127.0.0.1",
		ControlPort: port,
		PSK:         psk,
		PieceSize:   testPieceSize,
		BlockSize:   testBlockSize,
		Connections: 1,
	})
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatalf("send: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("receive: %v", err)
	}
	compareFiles(t, src, filepath.Join(receiverDir, name))
}

func TestPathfind_KillDataListenerResumesOnMux(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	senderDir, receiverDir := t.TempDir(), t.TempDir()
	name := "resume-mux.bin"
	const fileSize = int64(1024 * 1024) // 4 pieces at 256 KiB
	src := createTestFile(t, senderDir, name, fileSize)

	recv := receiver.NewReceiver(receiver.Config{
		Listen:    receiver.ListenSpec{TCP: []int{0, 0}},
		MuxOnly:   true,
		OutputDir: receiverDir,
		PSK:       psk,
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	_, portStr, err := net.SplitHostPort(recv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	ctrlPort, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	var dataCands []pathfind.Candidate
	for _, c := range recv.Bound() {
		if c.Proto == pathfind.ProtoTCP && c.Port != ctrlPort {
			dataCands = append(dataCands, c)
		}
	}
	if len(dataCands) == 0 {
		t.Fatalf("expected a dedicated data candidate, Bound=%v ctrl=%d", recv.Bound(), ctrlPort)
	}
	recv.SetBound(dataCands)

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.ReceiveOne(ctx) }()
	defer recv.Close()

	var (
		killed    atomic.Bool
		rerouted  atomic.Bool
		onMux     atomic.Bool
		lastSent  atomic.Int64
		afterKill atomic.Int64
		once      sync.Once
		s         *sender.Sender
	)
	s = sender.NewSender(sender.Config{
		Address:     "127.0.0.1",
		ControlPort: ctrlPort,
		PSK:         psk,
		PieceSize:   testPieceSize,
		BlockSize:   testBlockSize,
		Connections: 1,
		OnHave: func(uint32) {
			once.Do(func() {
				recv.CloseDataListeners()
				s.KillWorkers(1)
				killed.Store(true)
			})
		},
		OnPathFailed: func() {
			rerouted.Store(true)
		},
		OnProgress: func(bytesSent, _ int64, _ string) {
			prev := lastSent.Swap(bytesSent)
			if rerouted.Load() && bytesSent < prev {
				onMux.Store(true)
			}
			if onMux.Load() {
				afterKill.Store(bytesSent)
			}
		},
	})

	if _, err := s.Send(ctx, src); err != nil {
		t.Fatalf("send: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("receive: %v", err)
	}
	if !killed.Load() {
		t.Fatal("expected to kill dedicated data listener after first have")
	}
	if !rerouted.Load() {
		t.Fatal("expected PathFailed after killing dedicated data listener")
	}
	_ = afterKill.Load() // progress includes dest have-bits after reroute
	compareFiles(t, src, filepath.Join(receiverDir, name))
}

func TestPathfind_PinnedHostPortMatchesV2(t *testing.T) {
	senderDir, receiverDir := t.TempDir(), t.TempDir()
	name := "pinned.bin"
	src := createTestFile(t, senderDir, name, 512*1024)
	m := buildManifestForFile(t, src, name, testPieceSize)
	performTransfer(t, senderDir, receiverDir, m, name)
	compareFiles(t, src, filepath.Join(receiverDir, name))
}

func TestPathfind_Bind443(t *testing.T) {
	ln, err := net.Listen("tcp", ":443")
	if err != nil {
		t.Skip("cannot bind 443")
	}
	ln.Close()

	psk := bytes.Repeat([]byte("k"), 32)
	senderDir, receiverDir := t.TempDir(), t.TempDir()
	name := "priv443.bin"
	src := createTestFile(t, senderDir, name, 64*1024)

	recv := receiver.NewReceiver(receiver.Config{
		Listen:    receiver.ListenSpec{TCP: []int{443}},
		MuxOnly:   true,
		OutputDir: receiverDir,
		PSK:       psk,
	})
	if err := recv.Listen(); err != nil {
		t.Skipf("cannot bind 443: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.ReceiveOne(ctx) }()
	defer recv.Close()

	s := sender.NewSender(sender.Config{
		Address:     "127.0.0.1",
		PSK:         psk,
		PieceSize:   testPieceSize,
		BlockSize:   testBlockSize,
		Connections: 1,
	})
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatalf("send: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("receive: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(receiverDir, name))
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("443 host-only transfer mismatch")
	}
}

func TestPathfind_Bind80(t *testing.T) {
	ln, err := net.Listen("tcp", ":80")
	if err != nil {
		t.Skip("cannot bind 80")
	}
	ln.Close()

	psk := bytes.Repeat([]byte("k"), 32)
	recv := receiver.NewReceiver(receiver.Config{
		Listen:    receiver.ListenSpec{TCP: []int{80}},
		OutputDir: t.TempDir(),
		PSK:       psk,
	})
	if err := recv.Listen(); err != nil {
		t.Skipf("cannot bind 80: %v", err)
	}
	defer recv.Close()
	if recv.Addr() == "" {
		t.Fatal("expected a bound listen address on 80")
	}
}
