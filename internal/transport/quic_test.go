package transport

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

func TestQUIC_LoopbackHandshakeAndFrame(t *testing.T) {
	psk := bytes.Repeat([]byte("p"), 32)
	ln, err := ListenQUIC("127.0.0.1:0", psk)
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
		defer c.Close()
		b, err := c.ReadMessageWithLimit(64)
		if err != nil {
			errCh <- err
			return
		}
		errCh <- c.WriteMessage(b)
	}()
	cli, err := (QUICDialer{PSK: psk}).Dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if err := cli.WriteMessage([]byte("quic")); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}

func TestQUIC_CloseDeliversLastFrame(t *testing.T) {
	psk := bytes.Repeat([]byte("p"), 32)
	ln, err := ListenQUIC("127.0.0.1:0", psk)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	errCh := make(chan error, 1)
	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()
		b, err := c.ReadMessageWithLimit(64)
		if err != nil {
			errCh <- err
			return
		}
		got <- b
		errCh <- nil
	}()
	cli, err := (QUICDialer{PSK: psk}).Dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.WriteMessage([]byte("complete")); err != nil {
		t.Fatal(err)
	}
	if err := cli.Close(); err != nil {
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

func TestQUIC_CloseTearsDownConn(t *testing.T) {
	psk := bytes.Repeat([]byte("p"), 32)
	ln, err := ListenQUIC("127.0.0.1:0", psk)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = c.ReadMessageWithLimit(64)
		_ = c.Close()
	}()
	cli, err := (QUICDialer{PSK: psk}).Dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.WriteMessage([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := cli.Close(); err != nil {
		t.Fatal(err)
	}
	<-done
	qf := cli.(*quicFramer)
	if qf.conn == nil {
		t.Fatal("expected conn")
	}
	select {
	case <-qf.conn.Context().Done():
	case <-time.After(2 * time.Second):
		t.Fatal("QUIC conn still open after Close")
	}
}

func TestQUIC_ProbeSucceedsWithoutStream(t *testing.T) {
	psk := bytes.Repeat([]byte("p"), 32)
	ln, err := ListenQUIC("127.0.0.1:0", psk)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := (QUICDialer{PSK: psk}).Probe(ctx, ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
}

func TestQUIC_WrongPSK(t *testing.T) {
	serverPSK := bytes.Repeat([]byte("p"), 32)
	clientPSK := bytes.Repeat([]byte("q"), 32)
	ln, err := ListenQUIC("127.0.0.1:0", serverPSK)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = (QUICDialer{PSK: clientPSK}).Dial(ctx, ln.Addr().String())
	if err == nil {
		t.Fatal("expected handshake failure with wrong PSK")
	}
}

func TestQUIC_DialFilteredOnSilentUDP(t *testing.T) {
	psk := bytes.Repeat([]byte("p"), 32)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	_, err = (QUICDialer{PSK: psk}).Dial(ctx, pc.LocalAddr().String())
	if err == nil {
		t.Fatal("expected timeout against silent UDP")
	}
	if time.Since(start) < time.Second {
		t.Fatalf("dial returned too quickly: %v", err)
	}
}

func TestQUIC_Listen443SkipsIfUnprivileged(t *testing.T) {
	psk := bytes.Repeat([]byte("p"), 32)
	ln, err := ListenQUIC("127.0.0.1:443", psk)
	if err != nil {
		t.Skip("cannot bind 443")
	}
	defer ln.Close()
	if ua, ok := ln.Addr().(*net.UDPAddr); !ok || ua.Port != 443 {
		t.Fatalf("addr=%v", ln.Addr())
	}
}
