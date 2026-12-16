package relay

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/relaytoken"
)

// relayPair starts a relay (idle limit idle), parks a collector, and returns
// the collector's inner TLS conn (as Fetchy would see it) and the sender's
// raw TCP plus inner TLS conn, both spliced through the relay.
func relayPair(t *testing.T, idle time.Duration) (senderRaw *net.TCPConn, senderTLS, collectorTLS *tls.Conn) {
	t.Helper()
	dir := t.TempDir()
	tok := writeToken(t, dir, "lab-ams")
	store, err := relaytoken.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	rel := startRelayWith(t, store, func(r *Relay) { r.idle = idle })
	park, err := NewParkListener(ParkConfig{Relay: rel.FirstAddr(), Token: tok, MaxPark: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = park.Close() })
	cert := testCert(t)
	accepted := make(chan *tls.Conn, 1)
	go func() {
		c, err := park.Accept()
		if err != nil {
			t.Error(err)
			accepted <- nil
			return
		}
		srv := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
		if err := srv.Handshake(); err != nil {
			t.Error(err)
			accepted <- nil
			return
		}
		accepted <- srv
	}()
	waitParked(t, rel, "lab-ams")

	raw, err := net.DialTimeout("tcp", rel.FirstAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	cli := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "acme",
		NextProtos:         []string{string(relaytoken.RelayALPN("lab-ams")), "h2"},
	})
	if err := cli.Handshake(); err != nil {
		t.Fatal(err)
	}
	var srv *tls.Conn
	select {
	case srv = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("collector never accepted")
	}
	if srv == nil {
		t.FailNow()
	}
	t.Cleanup(func() { _ = srv.Close() })
	return raw.(*net.TCPConn), cli, srv
}

// A large random payload goes sender -> collector, the sender half-closes
// (inner close_notify, then TCP FIN), and the collector's reply (hash plus a
// full echo) still comes back through the relay intact.
func TestRelay_LargePayloadIntegrityAndHalfClose(t *testing.T) {
	const size = 16 << 20
	raw, cli, srv := relayPair(t, 5*time.Second)
	payload := randBytes(t, size)
	want := sha256.Sum256(payload)

	collectorErr := make(chan error, 1)
	go func() {
		got, err := io.ReadAll(srv) // ends at the sender's close_notify
		if err != nil {
			collectorErr <- err
			return
		}
		sum := sha256.Sum256(got)
		if _, err := srv.Write(sum[:]); err != nil {
			collectorErr <- err
			return
		}
		if _, err := srv.Write(got); err != nil {
			collectorErr <- err
			return
		}
		collectorErr <- srv.Close()
	}()

	if _, err := io.Copy(cli, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	if err := cli.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := raw.CloseWrite(); err != nil { // TCP FIN to the relay
		t.Fatal(err)
	}
	_ = raw.SetReadDeadline(time.Now().Add(60 * time.Second))
	var sum [32]byte
	if _, err := io.ReadFull(cli, sum[:]); err != nil {
		t.Fatalf("reply after half-close: %v", err)
	}
	if sum != want {
		t.Fatal("collector hash does not match the sent payload")
	}
	echo := sha256.New()
	n, err := io.Copy(echo, cli)
	if err != nil || n != size {
		t.Fatalf("echo: n=%d err=%v", n, err)
	}
	if !bytes.Equal(echo.Sum(nil), want[:]) {
		t.Fatal("echo hash does not match the sent payload")
	}
	if err := <-collectorErr; err != nil {
		t.Fatalf("collector: %v", err)
	}
}

// Through the real relay: an extra connection that only carries sender
// keepalives survives several idle limits; once fully silent it is closed.
func TestRelay_IdleKeptAliveThenClosed(t *testing.T) {
	const idle = 300 * time.Millisecond
	raw, cli, srv := relayPair(t, idle)

	got := make(chan error, 1)
	go func() {
		buf := make([]byte, 8)
		_, err := io.ReadFull(srv, buf)
		got <- err
	}()
	for i := 0; i < 8; i++ { // 8 x 150 ms, collector silent
		if _, err := cli.Write([]byte{byte(i)}); err != nil {
			t.Fatalf("keepalive %d: %v", i, err)
		}
		time.Sleep(idle / 2)
	}
	if err := <-got; err != nil {
		t.Fatalf("collector keepalives: %v", err)
	}
	if _, err := srv.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	_ = raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(cli, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("session dropped while kept alive: %q %v", buf, err)
	}

	start := time.Now()
	_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := cli.Read(buf)
	if err == nil {
		t.Fatal("silent session not closed")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("silent session still open after 5 s")
	}
	if took := time.Since(start); took < idle-50*time.Millisecond {
		t.Fatalf("closed after %v, before the %v limit", took, idle)
	}
}
