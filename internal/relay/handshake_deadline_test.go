package relay

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/relaytoken"
)

// captureClientHello returns the first TLS record a client would send.
func captureClientHello(t *testing.T, cfg *tls.Config) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() { _ = tls.Client(a, cfg).Handshake() }()
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(b, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, binary.BigEndian.Uint16(hdr[3:5]))
	if _, err := io.ReadFull(b, body); err != nil {
		t.Fatal(err)
	}
	return append(hdr, body...)
}

// A park client that sends its ClientHello and then stalls must not hold a
// relay connection slot forever.
func TestRelay_StalledParkHandshakeTimesOut(t *testing.T) {
	dir := t.TempDir()
	tok := writeToken(t, dir, "lab")
	store, err := relaytoken.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := startRelayWith(t, store, func(r *Relay) { r.hsWait = 300 * time.Millisecond })

	hello := captureClientHello(t, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         string(tok.ID),
		NextProtos:         []string{relaytoken.ALPNPark},
		MinVersion:         tls.VersionTLS13,
	})
	c, err := net.DialTimeout("tcp", r.FirstAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(hello); err != nil {
		t.Fatal(err)
	}
	// Never answer the server flight. The relay must drop us.
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	_, err = io.Copy(io.Discard, c)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("relay kept a stalled park handshake open for %v", time.Since(start))
	}
	if r.Parked("lab") != 0 {
		t.Fatal("stalled handshake must not park")
	}
}
