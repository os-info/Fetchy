package transport

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHTTPSMux_FramerExposesSNI(t *testing.T) {
	dir := t.TempDir()
	acme := bytes.Repeat([]byte("a"), 32)
	if err := os.WriteFile(filepath.Join(dir, "acme.key"), acme, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := LoadKeyStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ServerTLSFromStore(store)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := NewHTTPSControlServerWithConfig(ln, cfg, true)
	defer srv.Close()

	errCh := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		fr, err := srv.AcceptMux(ctx)
		if err != nil {
			errCh <- err
			return
		}
		defer fr.Close()
		if got := FramerServerName(fr); got != "acme" {
			errCh <- errMismatch("acme", []byte(got))
			return
		}
		if id := AuthenticatedKeyID(FramerServerName(fr), store); id != "acme" {
			errCh <- errMismatch("acme", []byte(id))
			return
		}
		_, err = fr.ReadMessageWithLimit(16)
		errCh <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cli, err := DialHTTPSControlSNI(ctx, ln.Addr().String(), acme, "acme")
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	mux, err := cli.OpenMux(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	if err := mux.WriteMessage([]byte("x")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for mux SNI")
	}
}

func TestHTTPSMux_WriteReadOneFrame(t *testing.T) {
	psk := bytes.Repeat([]byte("p"), 32)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv := NewHTTPSControlServer(ln, psk, true)
	defer srv.Close()

	errCh := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		fr, err := srv.AcceptMux(ctx)
		if err != nil {
			errCh <- err
			return
		}
		defer fr.Close()
		msg, err := fr.ReadMessageWithLimit(1024)
		if err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(msg, []byte("ping")) {
			errCh <- errMismatch("ping", msg)
			return
		}
		errCh <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctrl, mux, err := NewHTTPSControlClient(ctx, ln.Addr().String(), psk)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	if ctrl == nil {
		t.Fatal("expected control conn")
	}
	if err := mux.WriteMessage([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for server mux read")
	}
}

func TestHTTPSMux_CloseDeliversLastFrame(t *testing.T) {
	psk := bytes.Repeat([]byte("p"), 32)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv := NewHTTPSControlServer(ln, psk, true)
	defer srv.Close()

	errCh := make(chan error, 1)
	got := make(chan []byte, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		fr, err := srv.AcceptMux(ctx)
		if err != nil {
			errCh <- err
			return
		}
		defer fr.Close()
		msg, err := fr.ReadMessageWithLimit(1024)
		if err != nil {
			errCh <- err
			return
		}
		got <- msg
		errCh <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, mux, err := NewHTTPSControlClient(ctx, ln.Addr().String(), psk)
	if err != nil {
		t.Fatal(err)
	}
	if err := mux.WriteMessage([]byte("complete")); err != nil {
		t.Fatal(err)
	}
	if err := mux.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for last frame after Close")
	}
	if !bytes.Equal(<-got, []byte("complete")) {
		t.Fatal("last frame not delivered after Close")
	}
}

func TestHTTPSMux_ReadDeadline(t *testing.T) {
	psk := bytes.Repeat([]byte("p"), 32)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv := NewHTTPSControlServer(ln, psk, true)
	defer srv.Close()

	errCh := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		fr, err := srv.AcceptMux(ctx)
		if err != nil {
			errCh <- err
			return
		}
		defer fr.Close()
		if err := fr.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
			errCh <- err
			return
		}
		start := time.Now()
		_, err = fr.ReadMessageWithLimit(1024)
		if err == nil {
			errCh <- fmt.Errorf("expected deadline error")
			return
		}
		if d := time.Since(start); d > 500*time.Millisecond {
			errCh <- fmt.Errorf("ReadMessageWithLimit took %v, want <=500ms", d)
			return
		}
		errCh <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, mux, err := NewHTTPSControlClient(ctx, ln.Addr().String(), psk)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for mux read deadline")
	}
}

func TestHTTPSControl_DataALPNNoPinnedWriteDeadline(t *testing.T) {
	psk := bytes.Repeat([]byte("p"), 32)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := NewHTTPSControlServer(ln, psk, true)
	defer srv.Close()

	errCh := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		fr, err := srv.AcceptData(ctx)
		if err != nil {
			errCh <- err
			return
		}
		defer fr.Close()
		if err := fr.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			errCh <- err
			return
		}
		msg, err := fr.ReadMessageWithLimit(1024)
		if err != nil {
			errCh <- err
			return
		}
		if err := fr.SetWriteDeadline(time.Now().Add(time.Hour)); err != nil {
			errCh <- err
			return
		}
		errCh <- fr.WriteMessage(msg)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := TCPDialer{PSK: psk, NextProtos: []string{ALPNFetchy}}
	cli, err := d.Dial(ctx, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if err := cli.WriteMessage([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got, err := cli.ReadMessageWithLimit(1024)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "ping" {
		t.Fatalf("got %q", got)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for data ALPN write")
	}
}

func TestHTTPSMux_ServeHTTPUnknownPath404(t *testing.T) {
	s := &HTTPSControlServer{mux: true}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/nope", nil)
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("POST /nope got %d, want 404", rec.Code)
	}

	sMuxOff := &HTTPSControlServer{mux: false}
	recMux := httptest.NewRecorder()
	reqMux := httptest.NewRequest(http.MethodPost, httpsMuxPath, nil)
	sMuxOff.ServeHTTP(recMux, reqMux)
	if recMux.Code != http.StatusNotFound {
		t.Fatalf("POST /mux with mux disabled got %d, want 404", recMux.Code)
	}
}

func errMismatch(want string, got []byte) error {
	return &mismatchError{want: want, got: string(got)}
}

type mismatchError struct{ want, got string }

func (e *mismatchError) Error() string {
	return "got " + e.got + ", want " + e.want
}
