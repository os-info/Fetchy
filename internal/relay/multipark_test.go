package relay

import (
	"crypto/tls"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/relaytoken"
)

func TestSplitRelays(t *testing.T) {
	got := SplitRelays(" a.example , b.example:8443,,a.example ")
	want := []string{"a.example", "b.example:8443"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
	if SplitRelays("") != nil {
		t.Fatal("empty must give no relays")
	}
}

// deadAddr is a local address nothing listens on.
func deadAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// One relay down, the other up: the collector parks on the live one and a
// sender through it is accepted; the dead relay is not an error.
func TestMultiPark_OneRelayDownStillAccepts(t *testing.T) {
	dir := t.TempDir()
	tok := writeToken(t, dir, "lab-ams")
	store, err := relaytoken.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	rel := startRelay(t, store)
	mp, err := NewMultiParkListener([]string{deadAddr(t), rel.FirstAddr()}, ParkConfig{Token: tok, MaxPark: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mp.Close() })
	if a := mp.Addr().String(); !strings.Contains(a, rel.FirstAddr()) {
		t.Fatalf("Addr %q", a)
	}
	cert := testCert(t)
	errc := make(chan error, 1)
	go func() {
		c, err := mp.Accept()
		if err != nil {
			errc <- err
			return
		}
		srv := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
		buf := make([]byte, 4)
		if _, err := io.ReadFull(srv, buf); err != nil {
			errc <- err
			return
		}
		_, err = srv.Write(buf)
		errc <- err
	}()
	waitParked(t, rel, "lab-ams")
	clientEcho(t, rel.FirstAddr(), "lab-ams", "ping")
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

// Every relay failing before any park succeeded is an error from Accept,
// naming each relay.
func TestMultiPark_AllRelaysDownFails(t *testing.T) {
	tok := writeToken(t, t.TempDir(), "lab-ams")
	a, b := deadAddr(t), deadAddr(t)
	mp, err := NewMultiParkListener([]string{a, b}, ParkConfig{Token: tok, MaxPark: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mp.Close() })
	done := make(chan error, 1)
	go func() { _, err := mp.Accept(); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "every relay failed") ||
			!strings.Contains(err.Error(), a) || !strings.Contains(err.Error(), b) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Accept did not report that every relay failed")
	}
	_ = mp.Close()
	if _, err := mp.Accept(); err != net.ErrClosed {
		t.Fatalf("after Close: %v", err)
	}
}

func TestMultiPark_RejectsBadInput(t *testing.T) {
	tok := writeToken(t, t.TempDir(), "lab-ams")
	if _, err := NewMultiParkListener(nil, ParkConfig{Token: tok}); err == nil {
		t.Fatal("no relays must fail")
	}
	if _, err := NewMultiParkListener([]string{"ok.example", "relay.example:99999"}, ParkConfig{Token: tok}); err == nil {
		t.Fatal("bad address must fail")
	}
}
