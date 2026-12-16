package relay

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/relaytoken"
	"github.com/os-info/Fetchy/internal/transport"
)

func writeToken(t *testing.T, dir, slot string) relaytoken.Token {
	t.Helper()
	secret, err := transport.GeneratePSK(32)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := relaytoken.Format(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, slot+".token")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	tok, err := relaytoken.ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func startRelay(t *testing.T, store *relaytoken.Store) *Relay {
	t.Helper()
	return startRelayWith(t, store, nil)
}

// startRelayWith lets a test adjust the relay before Start.
func startRelayWith(t *testing.T, store *relaytoken.Store, tweak func(*Relay)) *Relay {
	t.Helper()
	r, err := New(Config{
		ListenTCP: []int{0},
		Tokens:    store,
	})
	if err != nil {
		t.Fatal(err)
	}
	if tweak != nil {
		tweak(r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(func() { _ = r.Close() })
	errCh := make(chan error, 1)
	go func() { errCh <- r.Start(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for r.FirstAddr() == "" {
		select {
		case err := <-errCh:
			t.Fatal(err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("relay did not bind")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return r
}

func waitParked(t *testing.T, r *Relay, slot string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for r.Parked(slot) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("slot %s never parked", slot)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func serveInnerEcho(t *testing.T, park *ParkListener, cert tls.Certificate, want string) {
	t.Helper()
	c, err := park.Accept()
	if err != nil {
		t.Error(err)
		return
	}
	srv := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
	if err := srv.Handshake(); err != nil {
		t.Error(err)
		return
	}
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(srv, buf); err != nil {
		t.Error(err)
		return
	}
	if string(buf) != want {
		t.Errorf("inner got %q want %q", buf, want)
		return
	}
	if _, err := srv.Write([]byte(want)); err != nil {
		t.Error(err)
	}
}

func clientEcho(t *testing.T, addr, slot, payload string) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	cli := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "acme",
		NextProtos:         []string{string(relaytoken.RelayALPN(relaytoken.TokenID(slot))), "h2"},
	})
	if err := cli.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(cli, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != payload {
		t.Fatalf("client got %q want %q", buf, payload)
	}
}

func TestRelay_ParkAndSpliceEcho(t *testing.T) {
	dir := t.TempDir()
	tok := writeToken(t, dir, "lab-ams")
	store, err := relaytoken.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	rel := startRelay(t, store)
	park, err := NewParkListener(ParkConfig{Relay: rel.FirstAddr(), Token: tok})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = park.Close() })
	cert := testCert(t)
	go serveInnerEcho(t, park, cert, "ping")
	waitParked(t, rel, "lab-ams")
	clientEcho(t, rel.FirstAddr(), "lab-ams", "ping")
}

func TestRelay_WrongTokenRejected(t *testing.T) {
	dir := t.TempDir()
	_ = writeToken(t, dir, "lab-ams")
	store, err := relaytoken.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	rel := startRelay(t, store)
	other := writeToken(t, t.TempDir(), "lab-ams")
	park, err := NewParkListener(ParkConfig{Relay: rel.FirstAddr(), Token: other})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = park.Close() })
	_, err = park.Accept()
	if err == nil {
		t.Fatal("park with the wrong secret must fail")
	}
}

func TestRelay_TwoSlots(t *testing.T) {
	dir := t.TempDir()
	tokA := writeToken(t, dir, "lab-ams")
	tokB := writeToken(t, dir, "lab-nyc")
	store, err := relaytoken.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	rel := startRelay(t, store)
	parkA, err := NewParkListener(ParkConfig{Relay: rel.FirstAddr(), Token: tokA})
	if err != nil {
		t.Fatal(err)
	}
	parkB, err := NewParkListener(ParkConfig{Relay: rel.FirstAddr(), Token: tokB})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = parkA.Close(); _ = parkB.Close() })
	cert := testCert(t)
	go serveInnerEcho(t, parkA, cert, "AAAA")
	go serveInnerEcho(t, parkB, cert, "BBBB")
	waitParked(t, rel, "lab-ams")
	waitParked(t, rel, "lab-nyc")
	clientEcho(t, rel.FirstAddr(), "lab-ams", "AAAA")
	clientEcho(t, rel.FirstAddr(), "lab-nyc", "BBBB")
}

func TestNew_RequiresTokens(t *testing.T) {
	_, err := New(Config{ListenTCP: []int{0}})
	if err == nil {
		t.Fatal("expected error")
	}
	if fmt.Sprint(err) == "" {
		t.Fatal("empty error")
	}
}
