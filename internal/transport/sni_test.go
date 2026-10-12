package transport

import (
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeKey(t *testing.T, dir, name string, psk []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), psk, 0600); err != nil {
		t.Fatal(err)
	}
}

func handshakeSNI(t *testing.T, srv *tls.Config, psk []byte, sni string) error {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	errCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		tc := tls.Server(c, srv)
		errCh <- tc.Handshake()
		_ = tc.Close()
	}()
	cli, err := NewClientTLSConfig(psk, sni)
	if err != nil {
		t.Fatal(err)
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	raw, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(raw, cli)
	_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
	cerr := tc.Handshake()
	_ = tc.Close()
	serr := <-errCh
	if cerr != nil {
		return cerr
	}
	return serr
}

func TestAuthenticatedKeyID(t *testing.T) {
	dir := t.TempDir()
	psk := []byte("0123456789abcdef")
	writeKey(t, dir, "acme.key", psk)
	store, err := LoadKeyStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if id := AuthenticatedKeyID("acme", store); id != "acme" {
		t.Fatalf("acme: %q", id)
	}
	if id := AuthenticatedKeyID("unknown", store); id != "" {
		t.Fatalf("unknown: %q", id)
	}
	if id := AuthenticatedKeyID("", store); id != "" {
		t.Fatalf("empty without default: %q", id)
	}
	writeKey(t, dir, "default.key", []byte("default-psk-16byt"))
	store, err = LoadKeyStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if id := AuthenticatedKeyID("", store); id != "default" {
		t.Fatalf("empty with default: %q", id)
	}
	if id := AuthenticatedKeyID("localhost", store); id != "default" {
		t.Fatalf("localhost with default: %q", id)
	}
}

func TestServerTLSFromStore_SelectsBySNI(t *testing.T) {
	dir := t.TempDir()
	acme := []byte("acme-psk-16bytes!")
	globex := []byte("globex-psk-16byte")
	writeKey(t, dir, "acme.key", acme)
	writeKey(t, dir, "globex.key", globex)
	store, err := LoadKeyStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ServerTLSFromStore(store)
	if err != nil {
		t.Fatal(err)
	}

	if err := handshakeSNI(t, srv, acme, "acme"); err != nil {
		t.Fatalf("acme/acme: %v", err)
	}
	if err := handshakeSNI(t, srv, globex, "acme"); err == nil {
		t.Fatal("globex PSK with acme SNI should fail")
	}
	if err := handshakeSNI(t, srv, acme, "unknown"); err == nil {
		t.Fatal("unknown SNI should fail")
	}
	if err := handshakeSNI(t, srv, acme, ""); err == nil {
		t.Fatal("empty SNI without default.key should fail")
	}

	def := []byte("default-psk-16byt")
	writeKey(t, dir, "default.key", def)
	store, err = LoadKeyStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv, err = ServerTLSFromStore(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := handshakeSNI(t, srv, def, ""); err != nil {
		t.Fatalf("empty SNI with default.key: %v", err)
	}
}
