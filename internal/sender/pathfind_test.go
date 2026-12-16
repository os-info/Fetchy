package sender

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/pathfind"
	"github.com/os-info/Fetchy/internal/receiver"
)

func TestPathfind_UnreachableControlExplainsCause(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	s := NewSender(Config{
		Address:     "127.0.0.1",
		ControlPort: port,
		PSK:         bytes.Repeat([]byte("k"), 32),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err = s.connect(ctx, 256<<10, 16<<10)
	if err == nil {
		t.Fatal("expected connection error")
	}
	var re *pathfind.ReachError
	if !errors.As(err, &re) {
		t.Fatalf("want ReachError, got %T: %v", err, err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "127.0.0.1:"+strconv.Itoa(port)) {
		t.Fatalf("missing addr in:\n%s", msg)
	}
	if !strings.Contains(msg, "detail:") {
		t.Fatalf("missing cause in:\n%s", msg)
	}
}

func TestPathfind_WrongPeerHTTPSExplainsCause(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"))
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	s := NewSender(Config{
		Address:     "127.0.0.1",
		ControlPort: port,
		PSK:         bytes.Repeat([]byte("k"), 32),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err = s.connect(ctx, 256<<10, 16<<10)
	if err == nil {
		t.Fatal("expected connection error")
	}
	var re *pathfind.ReachError
	if !errors.As(err, &re) || re.Class != pathfind.ClassWrongPeer {
		t.Fatalf("want wrong-peer ReachError, got %T %v", err, err)
	}
	if !strings.Contains(err.Error(), "not a Fetchy") {
		t.Fatalf("missing explanation:\n%s", err)
	}
}

func TestPathfind_SendToHostOnlyUsesMuxWhenDataPortClosed(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	payload := bytes.Repeat([]byte("m"), 64<<10)
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv := receiver.NewReceiver(receiver.Config{
		Listen:    receiver.ListenSpec{TCP: []int{0}},
		MuxOnly:   true,
		OutputDir: dstDir,
		PSK:       psk,
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	addr := recv.Addr()
	if addr == "" {
		t.Fatal("receiver did not bind HTTPS control")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.ReceiveOne(ctx) }()
	defer recv.Close()
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	s := NewSender(Config{
		Address:     "127.0.0.1",
		ControlPort: port,
		PSK:         psk,
		PieceSize:   256 << 10,
		BlockSize:   16 << 10,
		Connections: 1,
	})
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "f.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("roundtrip mismatch err=%v len(got)=%d", err, len(got))
	}
}

func TestPathfind_SendToHostOnlyUsesDedicatedTCP(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	payload := bytes.Repeat([]byte("t"), 64<<10)
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv := receiver.NewReceiver(receiver.Config{
		Listen:    receiver.ListenSpec{TCP: []int{0, 0}},
		OutputDir: dstDir,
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

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.ReceiveOne(ctx) }()
	defer recv.Close()

	s := NewSender(Config{
		Address:     "127.0.0.1",
		ControlPort: port,
		PSK:         psk,
		PieceSize:   256 << 10,
		BlockSize:   16 << 10,
		Connections: 1,
	})
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "f.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("roundtrip mismatch err=%v len(got)=%d", err, len(got))
	}
}

func TestPathfind_PathFailedRedialsSameSession(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	payload := bytes.Repeat([]byte("p"), 512<<10) // 2 pieces
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv := receiver.NewReceiver(receiver.Config{
		Listen:    receiver.ListenSpec{TCP: []int{0, 0}},
		OutputDir: dstDir,
		PSK:       psk,
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	_, portStr, err := net.SplitHostPort(recv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.ReceiveOne(ctx) }()
	defer recv.Close()

	var sid atomic.Value
	var mismatch atomic.Bool
	var killed atomic.Bool
	s := NewSender(Config{
		Address:     "127.0.0.1",
		ControlPort: port,
		PSK:         psk,
		PieceSize:   256 << 10,
		BlockSize:   16 << 10,
		Connections: 1,
	})
	var once sync.Once
	s.config.OnHave = func(p uint32) {
		cur := s.SessionID()
		if v := sid.Load(); v == nil {
			sid.Store(cur)
			once.Do(func() {
				killed.Store(true)
				s.KillWorkers(1)
			})
			return
		}
		if sid.Load().(string) != cur && cur != "" {
			mismatch.Store(true)
		}
	}

	if _, err := s.Send(ctx, src); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	if !killed.Load() {
		t.Fatal("expected to kill workers after first have")
	}
	if mismatch.Load() {
		t.Fatal("path fail redial used a different protocol session id")
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "f.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("roundtrip mismatch err=%v len(got)=%d", err, len(got))
	}
}

func TestPathfind_ReceiveOneReturnsWhenSenderAborts(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	// Let in-flight store.Save finish before TempDir RemoveAll.
	t.Cleanup(func() { time.Sleep(50 * time.Millisecond) })
	// The receiver grants each connection a 4 MiB credit window, so a payload
	// that fits in it can be fully sent and received before the sender's
	// abort lands, and then a nil return is correct. 12 MiB cannot: the sender
	// is still mid-transfer when the first have cancels it.
	payload := bytes.Repeat([]byte("a"), 12<<20)
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv := receiver.NewReceiver(receiver.Config{
		Listen:    receiver.ListenSpec{TCP: []int{0}},
		MuxOnly:   true,
		OutputDir: dstDir,
		PSK:       psk,
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	_, portStr, err := net.SplitHostPort(recv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	recvCtx, recvCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer recvCancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.ReceiveOne(recvCtx) }()
	defer recv.Close()

	sendCtx, sendCancel := context.WithCancel(context.Background())
	defer sendCancel()
	var once sync.Once
	s := NewSender(Config{
		Address:     "127.0.0.1",
		ControlPort: port,
		PSK:         psk,
		PieceSize:   256 << 10,
		BlockSize:   16 << 10,
		Connections: 1,
		SendWindow:  2 * (256 << 10), // keep the send partial when it is cancelled
		OnHave: func(uint32) {
			once.Do(sendCancel)
		},
	})
	_, sendErr := s.Send(sendCtx, src)
	if sendErr == nil {
		t.Fatal("sender: expected abort error")
	}

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("ReceiveOne returned nil after sender abort")
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			t.Fatalf("ReceiveOne only returned via ctx: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReceiveOne hung after sender abort")
	}
}

func TestPathfind_SelectsQUICWhenTCPFiltered(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	payload := bytes.Repeat([]byte("q"), 32<<10)
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv := receiver.NewReceiver(receiver.Config{
		Listen:    receiver.ListenSpec{TCP: []int{0}, UDP: []int{0}},
		OutputDir: dstDir,
		PSK:       psk,
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	addr := recv.Addr()
	if addr == "" {
		t.Fatal("receiver did not bind HTTPS control")
	}
	bound := recv.Bound()
	var quicPort int
	for _, c := range bound {
		if c.Proto == pathfind.ProtoQUIC {
			quicPort = c.Port
		}
	}
	if quicPort == 0 {
		t.Fatalf("expected a bound QUIC candidate, Bound=%v", bound)
	}
	recv.SetBound([]pathfind.Candidate{
		{Proto: pathfind.ProtoTCP, Port: 1, Pri: 1},
		{Proto: pathfind.ProtoQUIC, Port: quicPort, Pri: 2},
	})

	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.ReceiveOne(ctx) }()
	defer recv.Close()

	s := NewSender(Config{
		Address:     "127.0.0.1",
		ControlPort: port,
		PSK:         psk,
		PieceSize:   256 << 10,
		BlockSize:   16 << 10,
		Connections: 1,
	})
	if _, err := s.Send(ctx, src); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "f.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("roundtrip mismatch err=%v len(got)=%d", err, len(got))
	}
}

func TestPinnedHostPort_SkipsPathfind(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	payload := []byte("pinned-ok")
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv, cancel, errCh := startLoopbackReceiver(t, dstDir, psk)
	defer cancel()

	s := NewSender(Config{
		Address:     recv.Addr(),
		PSK:         psk,
		Connections: 1,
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
		t.Fatalf("pinned mismatch err=%v", err)
	}
}
