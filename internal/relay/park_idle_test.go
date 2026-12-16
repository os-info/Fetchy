package relay

import (
	"crypto/tls"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/relaytoken"
	"github.com/os-info/Fetchy/internal/transport"
)

// serveInnerEchoWithDeadline mimics HTTPSControlServer.handleRaw: it puts a
// handshake deadline on the conn as soon as Accept returns.
func serveInnerEchoWithDeadline(t *testing.T, park *ParkListener, cert tls.Certificate, want string, hs time.Duration) {
	t.Helper()
	c, err := park.Accept()
	if err != nil {
		t.Error(err)
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(hs))
	srv := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
	if err := srv.Handshake(); err != nil {
		t.Errorf("inner handshake: %v", err)
		return
	}
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(srv, buf); err != nil {
		t.Error(err)
		return
	}
	_, _ = srv.Write(buf)
}

// Regression: a collector parked longer than its handshake deadline used to
// drop the park, and the relay then spliced the next sender onto the dead
// socket ("peer closed the connection" for every later send).
func TestPark_IdleParkOutlivesHandshakeDeadline(t *testing.T) {
	dir := t.TempDir()
	tok := writeToken(t, dir, "lab-ams")
	store, err := relaytoken.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	rel := startRelay(t, store)
	park, err := NewParkListener(ParkConfig{Relay: rel.FirstAddr(), Token: tok, MaxPark: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = park.Close() })
	cert := testCert(t)
	go serveInnerEchoWithDeadline(t, park, cert, "late", 200*time.Millisecond)
	waitParked(t, rel, "lab-ams")
	time.Sleep(800 * time.Millisecond) // well past the 200ms handshake deadline
	clientEcho(t, rel.FirstAddr(), "lab-ams", "late")
}

// deadPark completes a park handshake as a collector would, then drops it.
func deadPark(t *testing.T, addr string, tok relaytoken.Token) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := transport.NewClientTLSConfig(tok.Secret, string(tok.ID))
	if err != nil {
		t.Fatal(err)
	}
	cfg.NextProtos = []string{relaytoken.ALPNPark}
	c := tls.Client(raw, cfg)
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

// The relay must skip parked sockets the collector already closed
// (collector restart, uplink loss) instead of splicing a sender onto them.
func TestRelay_SkipsDeadParks(t *testing.T) {
	dir := t.TempDir()
	tok := writeToken(t, dir, "lab-ams")
	store, err := relaytoken.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	rel := startRelay(t, store)
	for i := 0; i < 4; i++ {
		deadPark(t, rel.FirstAddr(), tok)
	}
	deadline := time.Now().Add(3 * time.Second)
	for rel.Parked("lab-ams") < 4 {
		if time.Now().After(deadline) {
			t.Fatalf("parked %d, want 4", rel.Parked("lab-ams"))
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)

	park, err := NewParkListener(ParkConfig{Relay: rel.FirstAddr(), Token: tok, MaxPark: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = park.Close() })
	cert := testCert(t)
	go serveInnerEcho(t, park, cert, "live")
	for rel.Parked("lab-ams") < 5 {
		if time.Now().After(deadline) {
			t.Fatal("collector never parked")
		}
		time.Sleep(10 * time.Millisecond)
	}
	clientEcho(t, rel.FirstAddr(), "lab-ams", "live")
}

// Regression: a park handshake that completes while the listener is closing
// used to release its sem slot twice (parkConn.Close in park, then parkLoop on
// the returned net.ErrClosed). The extra release stole a slot owned by
// another parked conn or blocked forever on an empty sem, which hung
// ParkListener.Close / the parkLoop goroutine and, in CI, the relay failover
// test cleanup until the 10 minute test timeout.
func TestPark_CloseDuringHandshakeReleasesSlotOnce(t *testing.T) {
	dir := t.TempDir()
	tok := writeToken(t, dir, "lab-ams")
	store, err := relaytoken.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	rel := startRelay(t, store)
	park, err := NewParkListener(ParkConfig{Relay: rel.FirstAddr(), Token: tok, MaxPark: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = park.Close() })

	// The second handshake stops after it completes, so the test can close the
	// listener while that handshake is "finishing".
	reached := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	park.afterHandshake = func() {
		if calls.Add(1) == 2 {
			close(reached)
			<-release
		}
	}

	// Slot 1: a normally parked conn, waiting for a sender.
	park.sem <- struct{}{}
	if _, err := park.park(); err != nil {
		t.Fatal(err)
	}

	// Slot 2: parkLoop dials and finishes its handshake, then waits in the hook.
	loopDone := make(chan struct{})
	go func() {
		park.parkLoop()
		close(loopDone)
	}()
	select {
	case <-reached:
	case <-time.After(5 * time.Second):
		t.Fatal("second park handshake never completed")
	}

	closeDone := make(chan struct{})
	go func() {
		_ = park.Close() // closes slot 1's idle conn
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("ParkListener.Close hung")
	}
	close(release) // handshake finishes after the listener closed

	select {
	case <-loopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("parkLoop hung: sem slot released twice (blocked on empty sem)")
	}
	if n := len(park.sem); n != 0 {
		t.Fatalf("%d sem slots still held after close, want 0", n)
	}
}
