package relay

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/relaytoken"
)

func TestPeekHello_RelayALPN(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		cfg := &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "acme",
			NextProtos:         []string{relaytoken.RelayALPN("lab-ams"), "h2", "fetchy"},
		}
		_ = tls.Client(c1, cfg).Handshake()
	}()

	got, rest, err := PeekHello(c2, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = rest.Close()
	if got.ServerName != "acme" {
		t.Fatalf("SNI=%q", got.ServerName)
	}
	if relaytoken.SlotFromALPN(got.ALPNs) != "lab-ams" {
		t.Fatalf("ALPNs=%v", got.ALPNs)
	}
	if relaytoken.IsPark(got.ALPNs) {
		t.Fatal("sender hello must not be park")
	}
}

func TestPeekHello_ParkALPN(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		cfg := &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "lab-ams",
			NextProtos:         []string{relaytoken.ALPNPark},
		}
		_ = tls.Client(c1, cfg).Handshake()
	}()

	got, rest, err := PeekHello(c2, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = rest.Close()
	if got.ServerName != "lab-ams" {
		t.Fatalf("SNI=%q", got.ServerName)
	}
	if !relaytoken.IsPark(got.ALPNs) {
		t.Fatalf("ALPNs=%v", got.ALPNs)
	}
}

func TestPeekHello_PrefixCompletesHandshake(t *testing.T) {
	cert := testCert(t)
	serverCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	}
	clientCfg := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "acme",
		NextProtos:         []string{relaytoken.RelayALPN("lab-ams"), "h2"},
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	errCh := make(chan error, 1)
	go func() {
		_, rest, err := PeekHello(c2, 2*time.Second)
		if err != nil {
			errCh <- err
			return
		}
		srv := tls.Server(rest, serverCfg)
		if err := srv.Handshake(); err != nil {
			errCh <- err
			return
		}
		buf := make([]byte, 4)
		n, err := io.ReadFull(srv, buf)
		if err != nil {
			errCh <- err
			return
		}
		if string(buf[:n]) != "ping" {
			errCh <- errString("got " + string(buf[:n]))
			return
		}
		_, _ = srv.Write([]byte("pong"))
		errCh <- nil
	}()

	cli := tls.Client(c1, clientCfg)
	if err := cli.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(cli, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "pong" {
		t.Fatalf("got %q", buf)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "acme"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"acme"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
