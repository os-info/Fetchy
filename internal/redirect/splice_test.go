package redirect

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/receiver"
)

// startRedirector fronts backend with a redirector using a short idle limit.
func startRedirector(t *testing.T, backend net.Listener, idle time.Duration) string {
	t.Helper()
	_, bport, err := net.SplitHostPort(backend.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(Config{Listen: receiver.ListenSpec{TCP: []int{0}}, Backend: "127.0.0.1:" + bport})
	if err != nil {
		t.Fatal(err)
	}
	r.idle = idle
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = r.Start(ctx) }()
	t.Cleanup(func() { cancel(); _ = r.Close() })
	return waitBound(t, r)
}

// Traffic one way only (sender keepalives on an extra data connection, the
// collector silent) must keep the session open past the idle limit: the
// redirector used to time out each direction on its own and cut it after
// 60 s. Afterwards the silent direction still works.
func TestRedirector_OneWayTrafficKeepsSessionAlive(t *testing.T) {
	const idle = 300 * time.Millisecond
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backendLn.Close() }()
	got := make(chan int64, 1)
	reply := make(chan struct{})
	go func() {
		c, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		var n int64
		buf := make([]byte, 64)
		for {
			k, err := c.Read(buf)
			n += int64(k)
			if k > 0 && buf[k-1] == '!' {
				break
			}
			if err != nil {
				got <- -1
				return
			}
		}
		got <- n
		<-reply
		_, _ = c.Write([]byte("late reply"))
	}()
	front := startRedirector(t, backendLn, idle)
	c, err := net.DialTimeout("tcp", front, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	// Keepalives every half limit for five limits, nothing coming back.
	for i := 0; i < 10; i++ {
		if _, err := c.Write([]byte("k")); err != nil {
			t.Fatalf("keepalive %d: %v (session cut while one way was busy)", i, err)
		}
		time.Sleep(idle / 2)
	}
	if _, err := c.Write([]byte("!")); err != nil {
		t.Fatal(err)
	}
	if n := <-got; n != 11 {
		t.Fatalf("collector got %d bytes, want 11", n)
	}
	close(reply)
	buf := make([]byte, 10)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "late reply" {
		t.Fatalf("silent direction after one-way traffic: %q %v", buf, err)
	}
}

// A sender that half-closes (FIN) still gets the collector's reply.
func TestRedirector_HalfCloseKeepsReply(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backendLn.Close() }()
	go func() {
		c, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		b, _ := io.ReadAll(c) // until the forwarded FIN
		time.Sleep(50 * time.Millisecond)
		sum := sha256.Sum256(b)
		_, _ = c.Write(sum[:])
	}()
	front := startRedirector(t, backendLn, 5*time.Second)
	c, err := net.DialTimeout("tcp", front, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	payload := make([]byte, 8<<20)
	_, _ = rand.Read(payload)
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(payload)
	if !bytes.Equal(got, want[:]) {
		t.Fatalf("reply after half-close: %x (%d bytes), want %x", got, len(got), want)
	}
}

// Large payloads both ways at once arrive intact.
func TestRedirector_LargePayloadBothWays(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backendLn.Close() }()
	down := make([]byte, 16<<20)
	_, _ = rand.Read(down)
	upSum := make(chan [32]byte, 1)
	go func() {
		c, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		wrote := make(chan struct{})
		go func() {
			defer close(wrote)
			_, _ = c.Write(down)
			_ = c.(*net.TCPConn).CloseWrite()
		}()
		h := sha256.New()
		_, _ = io.Copy(h, c)
		var s [32]byte
		copy(s[:], h.Sum(nil))
		upSum <- s
		<-wrote // close only after our own half is sent
	}()
	front := startRedirector(t, backendLn, 5*time.Second)
	c, err := net.DialTimeout("tcp", front, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	up := make([]byte, 16<<20)
	_, _ = rand.Read(up)
	go func() {
		_, _ = c.Write(up)
		_ = c.(*net.TCPConn).CloseWrite()
	}()
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	gotDown, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(gotDown) != sha256.Sum256(down) {
		t.Fatal("collector -> sender payload damaged")
	}
	if <-upSum != sha256.Sum256(up) {
		t.Fatal("sender -> collector payload damaged")
	}
}
