package relay

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/relaytoken"
)

// tcpPair returns the two ends of a loopback TCP connection.
func tcpPair(t *testing.T) (client, server *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	acc := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		acc <- c
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s := <-acc
	if s == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	return c.(*net.TCPConn), s.(*net.TCPConn)
}

type spliceResult struct {
	aToB, bToA int64
	took       time.Duration
}

// startSplice relays sender <-> collector through two TCP pairs, like the
// relay does, and returns the outer ends plus the result channel.
func startSplice(t *testing.T, ctxDone <-chan struct{}, idle time.Duration, until time.Time) (sender, collector *net.TCPConn, res <-chan spliceResult) {
	t.Helper()
	sender, a := tcpPair(t)
	collector, b := tcpPair(t)
	ch := make(chan spliceResult, 1)
	go func() {
		start := time.Now()
		ab, ba := spliceUntil(ctxDone, a, b, idle, until)
		ch <- spliceResult{aToB: ab, bToA: ba, took: time.Since(start)}
	}()
	return sender, collector, ch
}

func waitSplice(t *testing.T, res <-chan spliceResult, within time.Duration) spliceResult {
	t.Helper()
	select {
	case r := <-res:
		return r
	case <-time.After(within):
		t.Fatalf("splice still running after %v", within)
	}
	return spliceResult{}
}

func far() time.Time { return time.Now().Add(time.Hour) }

func TestSpliceIdleLimitAtLeastThreeKeepalives(t *testing.T) {
	// sender.DefaultKeepalive is 120 s; the relay package cannot import
	// sender, so the cross-package check is TestSpliceIdleCoversKeepalive in
	// keepalive_test.go. This pins the value itself and the 24 h cap.
	if spliceIdle < 3*120*time.Second {
		t.Fatalf("spliceIdle %v < 3 x 120 s keepalive", spliceIdle)
	}
	if maxSession != 24*time.Hour {
		t.Fatalf("maxSession %v, want 24h", maxSession)
	}
	r, err := New(Config{ListenTCP: []int{0}, Tokens: testStore(t)})
	if err != nil {
		t.Fatal(err)
	}
	if r.idle != spliceIdle {
		t.Fatalf("relay idle %v, want %v", r.idle, spliceIdle)
	}
}

// Traffic in ONE direction only (sender keepalives, collector silent), at an
// interval below the limit, keeps the whole session up for several limits.
func TestSplice_OneWayTrafficKeepsSessionAlive(t *testing.T) {
	const idle = 300 * time.Millisecond
	sender, collector, res := startSplice(t, nil, idle, far())

	got := make(chan int, 1)
	go func() {
		n, _ := io.Copy(io.Discard, io.LimitReader(collector, 10))
		got <- int(n)
	}()
	for i := 0; i < 10; i++ { // 10 x 150 ms = 5 idle limits
		if _, err := sender.Write([]byte{byte(i)}); err != nil {
			t.Fatalf("keepalive %d: %v", i, err)
		}
		time.Sleep(idle / 2)
	}
	if n := <-got; n != 10 {
		t.Fatalf("collector got %d keepalive bytes, want 10", n)
	}
	// The silent direction must still work.
	if _, err := collector.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	_ = sender.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(sender, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("reply after keepalives: %q %v", buf, err)
	}
	select {
	case r := <-res:
		t.Fatalf("session ended early: %+v", r)
	default:
	}
	_ = sender.Close()
	_ = collector.Close()
	r := waitSplice(t, res, 2*time.Second)
	if r.aToB != 10 || r.bToA != 4 {
		t.Fatalf("byte counts a->b %d b->a %d, want 10 and 4", r.aToB, r.bToA)
	}
}

// A truly idle session is closed after the limit (plus at most two ticks),
// and both outer ends see it.
func TestSplice_SilentSessionClosedAfterIdle(t *testing.T) {
	const idle = 300 * time.Millisecond
	sender, collector, res := startSplice(t, nil, idle, far())
	r := waitSplice(t, res, 3*time.Second)
	if r.took < idle {
		t.Fatalf("closed after %v, before the %v limit", r.took, idle)
	}
	if max := idle + 2*(idle/8) + 500*time.Millisecond; r.took > max {
		t.Fatalf("closed after %v, want <= %v", r.took, max)
	}
	for name, c := range map[string]net.Conn{"sender": sender, "collector": collector} {
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatalf("%s: read succeeded on a closed session", name)
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatalf("%s: still open after idle close", name)
		}
	}
}

// The 24 h cap still ends a busy session.
func TestSplice_SessionCapEndsBusySession(t *testing.T) {
	const idle = 5 * time.Second
	sender, collector, res := startSplice(t, nil, idle, time.Now().Add(400*time.Millisecond))
	go func() { _, _ = io.Copy(io.Discard, collector) }()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := sender.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	r := waitSplice(t, res, 3*time.Second)
	if r.took < 350*time.Millisecond || r.aToB == 0 {
		t.Fatalf("cap: took %v, a->b %d", r.took, r.aToB)
	}
}

func TestSplice_ContextCancelAborts(t *testing.T) {
	done := make(chan struct{})
	_, _, res := startSplice(t, done, time.Hour, far())
	time.Sleep(50 * time.Millisecond)
	close(done)
	waitSplice(t, res, 2*time.Second)
}

// EOF in one direction is a half-close: the other direction keeps flowing.
func TestSplice_HalfCloseBothWays(t *testing.T) {
	sender, collector, res := startSplice(t, nil, 5*time.Second, far())
	if _, err := sender.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := sender.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = collector.SetReadDeadline(time.Now().Add(2 * time.Second))
	req, err := io.ReadAll(collector)
	if err != nil || string(req) != "request" {
		t.Fatalf("collector read %q %v, want request + EOF", req, err)
	}
	// After the sender's FIN, the reply must still get through.
	if _, err := collector.Write([]byte("reply after half-close")); err != nil {
		t.Fatal(err)
	}
	if err := collector.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = sender.SetReadDeadline(time.Now().Add(2 * time.Second))
	rep, err := io.ReadAll(sender)
	if err != nil || string(rep) != "reply after half-close" {
		t.Fatalf("sender read %q %v", rep, err)
	}
	r := waitSplice(t, res, 2*time.Second)
	if r.aToB != 7 || r.bToA != 22 {
		t.Fatalf("byte counts a->b %d b->a %d, want 7 and 22", r.aToB, r.bToA)
	}
}

// The peeked ClientHello bytes are replayed before the raw stream and counted.
func TestSplice_ReplaysPrefix(t *testing.T) {
	sender, a := tcpPair(t)
	collector, b := tcpPair(t)
	res := make(chan int64, 1)
	go func() {
		ab, _ := spliceUntil(nil, &prefixConn{Conn: a, peeked: []byte("HELLO|")}, b, 5*time.Second, far())
		res <- ab
	}()
	if _, err := sender.Write([]byte("body")); err != nil {
		t.Fatal(err)
	}
	_ = sender.CloseWrite()
	_ = collector.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(collector)
	if err != nil || string(got) != "HELLO|body" {
		t.Fatalf("collector got %q %v", got, err)
	}
	_ = collector.CloseWrite()
	select {
	case n := <-res:
		if n != 10 {
			t.Fatalf("a->b %d, want 10", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("splice did not end")
	}
}

// Large random payloads in both directions at once arrive intact.
func TestSplice_LargePayloadIntegrity(t *testing.T) {
	const size = 32 << 20
	sender, collector, res := startSplice(t, nil, 5*time.Second, far())
	up := randBytes(t, size)
	down := randBytes(t, size)

	type got struct {
		sum [32]byte
		n   int64
		err error
	}
	readHash := func(c *net.TCPConn, out chan<- got) {
		h := sha256.New()
		n, err := io.Copy(h, c)
		var g got
		copy(g.sum[:], h.Sum(nil))
		g.n, g.err = n, err
		out <- g
	}
	atCollector := make(chan got, 1)
	atSender := make(chan got, 1)
	go readHash(collector, atCollector)
	go readHash(sender, atSender)
	go func() {
		_, _ = io.Copy(sender, bytes.NewReader(up))
		_ = sender.CloseWrite()
	}()
	go func() {
		_, _ = io.Copy(collector, bytes.NewReader(down))
		_ = collector.CloseWrite()
	}()
	for _, tc := range []struct {
		name string
		ch   chan got
		want []byte
	}{{"sender->collector", atCollector, up}, {"collector->sender", atSender, down}} {
		select {
		case g := <-tc.ch:
			if g.err != nil || g.n != size || g.sum != sha256.Sum256(tc.want) {
				t.Fatalf("%s: n=%d err=%v hash match=%v", tc.name, g.n, g.err, g.sum == sha256.Sum256(tc.want))
			}
		case <-time.After(60 * time.Second):
			t.Fatalf("%s: timed out", tc.name)
		}
	}
	r := waitSplice(t, res, 5*time.Second)
	if r.aToB != size || r.bToA != size {
		t.Fatalf("byte counts a->b %d b->a %d, want %d", r.aToB, r.bToA, size)
	}
}

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func testStore(t *testing.T) *relaytoken.Store {
	t.Helper()
	dir := t.TempDir()
	_ = writeToken(t, dir, "lab-ams")
	store, err := relaytoken.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	return store
}
