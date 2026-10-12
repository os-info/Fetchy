package transport

// Closed-finding probes for H-6 / M-1: session tickets must stay disabled
// and a ticket minted for one tenant must not resume as another.

import (
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// anySNICache returns the same ticket for every cache key so a client can
// resume with a different SNI than the handshake that minted the ticket.
type anySNICache struct {
	mu sync.Mutex
	st *tls.ClientSessionState
}

func (c *anySNICache) Get(sessionKey string) (*tls.ClientSessionState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.st == nil {
		return nil, false
	}
	return c.st, true
}

func (c *anySNICache) Put(sessionKey string, cs *tls.ClientSessionState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.st = cs
}

func TestSecCrossTenantSessionResume(t *testing.T) {
	dir := t.TempDir()
	acmePSK := []byte("acme-psk-16bytes!")
	globexPSK := []byte("globex-psk-16byt!")
	if err := os.WriteFile(filepath.Join(dir, "acme.key"), acmePSK, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "globex.key"), globexPSK, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := LoadKeyStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ServerTLSFromStore(store)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	type srvObs struct {
		err    error
		sni    string
		resume bool
	}
	srvCh := make(chan srvObs, 2)
	go func() {
		for i := 0; i < 2; i++ {
			c, err := ln.Accept()
			if err != nil {
				srvCh <- srvObs{err: err}
				return
			}
			tc := tls.Server(c, srv)
			_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
			herr := tc.Handshake()
			st := tc.ConnectionState()
			// Keep the conn open so TLS 1.3 NewSessionTicket can be written.
			time.Sleep(200 * time.Millisecond)
			_ = tc.Close()
			srvCh <- srvObs{err: herr, sni: st.ServerName, resume: st.DidResume}
		}
	}()

	cache := &anySNICache{}
	dial := func(psk []byte, sni string) (didResume bool, err error) {
		cli, err := NewClientTLSConfig(psk, sni)
		if err != nil {
			return false, err
		}
		// Attacker client: re-enable tickets so DidResume is not vacuously
		// false. Stock NewClientTLSConfig disables them (H-6).
		cli.SessionTicketsDisabled = false
		cli.ClientSessionCache = cache
		d := net.Dialer{Timeout: 3 * time.Second}
		raw, err := d.Dial("tcp", ln.Addr().String())
		if err != nil {
			return false, err
		}
		tc := tls.Client(raw, cli)
		_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
		err = tc.Handshake()
		if err == nil {
			// Tickets arrive post-handshake; a short Read pulls NewSessionTicket.
			_ = tc.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			buf := make([]byte, 1)
			_, _ = tc.Read(buf)
		}
		st := tc.ConnectionState()
		_ = tc.Close()
		return st.DidResume, err
	}

	resume1, err := dial(acmePSK, "acme")
	if err != nil {
		t.Fatalf("full handshake acme: %v", err)
	}
	s1 := <-srvCh
	if s1.err != nil {
		t.Fatalf("server full handshake: %v", s1.err)
	}
	t.Logf("handshake 1: clientResume=%v serverResume=%v sni=%q", resume1, s1.resume, s1.sni)

	resume2, err := dial(acmePSK, "globex")
	s2 := <-srvCh
	if err == nil {
		t.Fatal("cross-tenant resume must fail")
	}
	if s2.err == nil {
		t.Fatal("cross-tenant resume must fail")
	}
	if resume2 || s2.resume {
		t.Fatalf("cross-tenant resume must not DidResume: client=%v server=%v", resume2, s2.resume)
	}
	t.Logf("handshake 2 rejected: client=%v server=%v", err, s2.err)
}

func TestSecSessionTicketsNotDisabled(t *testing.T) {
	psk := []byte("0123456789abcdef")
	cfg, err := NewTLSConfig(psk)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.SessionTicketsDisabled {
		t.Fatal("NewTLSConfig SessionTicketsDisabled must be true")
	}
	if cfg.VerifyConnection == nil {
		t.Fatal("NewTLSConfig VerifyConnection must be set")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "acme.key"), psk, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := LoadKeyStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := ServerTLSFromStore(store)
	if err != nil {
		t.Fatal(err)
	}
	if !parent.SessionTicketsDisabled {
		t.Fatal("ServerTLSFromStore parent SessionTicketsDisabled must be true")
	}
}
