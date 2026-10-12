package redirect

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/receiver"
)

func TestRedirector_SplicesTCPEcho(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	go func() {
		c, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(c, c)
	}()

	_, bport, err := net.SplitHostPort(backendLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	r, err := New(Config{
		Listen:  receiver.ListenSpec{TCP: []int{0}},
		Backend: "127.0.0.1:" + bport,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- r.Start(ctx) }()
	defer r.Close()

	front := waitBound(t, r)
	c, err := net.DialTimeout("tcp", front, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("got %q", buf)
	}
	cancel()
}

func TestRedirector_DoesNotDialUntilFirstByte(t *testing.T) {
	got := make(chan struct{}, 1)
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	go func() {
		c, err := backendLn.Accept()
		if err != nil {
			return
		}
		c.Close()
		got <- struct{}{}
	}()
	_, bport, _ := net.SplitHostPort(backendLn.Addr().String())
	r, err := New(Config{
		Listen:  receiver.ListenSpec{TCP: []int{0}},
		Backend: "127.0.0.1:" + bport,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Start(ctx)
	defer r.Close()
	front := waitBound(t, r)
	c, err := net.DialTimeout("tcp", front, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case <-got:
		t.Fatal("backend dialed before client sent a byte")
	case <-time.After(150 * time.Millisecond):
	}
	if _, err := c.Write([]byte{0x16}); err != nil { // TLS handshake type
		t.Fatal(err)
	}
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("backend never dialed after first byte")
	}
}

func TestNew_RejectsEmptyBackend(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("empty backend must fail")
	}
}

func TestRedirector_RejectsOverMaxConns(t *testing.T) {
	hold := make(chan struct{})
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	go func() {
		c, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		<-hold
	}()
	_, bport, _ := net.SplitHostPort(backendLn.Addr().String())
	r, err := New(Config{
		Listen:   receiver.ListenSpec{TCP: []int{0}},
		Backend:  "127.0.0.1:" + bport,
		MaxConns: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Start(ctx)
	defer r.Close()
	front := waitBound(t, r)

	c1, err := net.DialTimeout("tcp", front, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	time.Sleep(50 * time.Millisecond)
	c2, err := net.DialTimeout("tcp", front, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	c2.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	one := make([]byte, 1)
	if _, err := c2.Read(one); err == nil {
		t.Fatal("second connection should be closed when at max")
	}
	close(hold)
}

func TestRedirector_IdleTimeoutCloses(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	hold := make(chan struct{})
	go func() {
		c, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		one := make([]byte, 1)
		_, _ = c.Read(one)
		<-hold
	}()
	_, bport, err := net.SplitHostPort(backendLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(Config{
		Listen:  receiver.ListenSpec{TCP: []int{0}},
		Backend: "127.0.0.1:" + bport,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.idle = 200 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Start(ctx)
	defer r.Close()
	front := waitBound(t, r)

	c, err := net.DialTimeout("tcp", front, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte{0x16}); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	_, err = c.Read(buf)
	if err == nil {
		t.Fatal("connection should close after idle")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("timed out waiting for idle close; splice did not apply idle deadline")
	}
	close(hold)
}

func waitBound(t *testing.T, r *Redirector) string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if a := r.FirstAddr(); a != "" {
			return a
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("redirector did not bind")
	return ""
}
