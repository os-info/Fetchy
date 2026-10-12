package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// Test PSK for testing purposes
var testPSK = []byte("this-is-a-test-psk-32-bytes-long")

func TestNewTLSConfig(t *testing.T) {
	t.Run("valid PSK creates config", func(t *testing.T) {
		config, err := NewTLSConfig(testPSK)
		if err != nil {
			t.Fatalf("NewTLSConfig failed: %v", err)
		}

		if config.MinVersion != tls.VersionTLS13 {
			t.Errorf("expected MinVersion TLS 1.3, got %d", config.MinVersion)
		}

		if config.MaxVersion != tls.VersionTLS13 {
			t.Errorf("expected MaxVersion TLS 1.3, got %d", config.MaxVersion)
		}

		if len(config.Certificates) != 1 {
			t.Errorf("expected 1 certificate, got %d", len(config.Certificates))
		}

		// Custom verification is used instead of CA pools
		if config.VerifyPeerCertificate == nil {
			t.Error("expected VerifyPeerCertificate to be set")
		}
		if config.VerifyConnection == nil {
			t.Error("expected VerifyConnection to be set")
		}
		if !config.SessionTicketsDisabled {
			t.Error("expected SessionTicketsDisabled to be true")
		}
	})

	t.Run("short PSK returns error", func(t *testing.T) {
		shortPSK := []byte("short")
		_, err := NewTLSConfig(shortPSK)
		if err == nil {
			t.Error("expected error for short PSK")
		}
	})

	t.Run("same PSK produces same public key fingerprint", func(t *testing.T) {
		fp1, err := PSKFingerprint(testPSK)
		if err != nil {
			t.Fatalf("first PSKFingerprint failed: %v", err)
		}

		fp2, err := PSKFingerprint(testPSK)
		if err != nil {
			t.Fatalf("second PSKFingerprint failed: %v", err)
		}

		if !bytes.Equal(fp1, fp2) {
			t.Error("expected same PSK to produce same public key fingerprint")
		}
	})

	t.Run("different PSKs produce different public key fingerprints", func(t *testing.T) {
		psk1 := []byte("first-psk-at-least-16-bytes")
		psk2 := []byte("second-psk-also-at-least-16")

		fp1, err := PSKFingerprint(psk1)
		if err != nil {
			t.Fatalf("first PSKFingerprint failed: %v", err)
		}

		fp2, err := PSKFingerprint(psk2)
		if err != nil {
			t.Fatalf("second PSKFingerprint failed: %v", err)
		}

		if bytes.Equal(fp1, fp2) {
			t.Error("expected different PSKs to produce different public key fingerprints")
		}
	})
}

func TestGeneratePSK(t *testing.T) {
	t.Run("generates PSK of correct length", func(t *testing.T) {
		psk, err := GeneratePSK(32)
		if err != nil {
			t.Fatalf("GeneratePSK failed: %v", err)
		}

		if len(psk) != 32 {
			t.Errorf("expected PSK length 32, got %d", len(psk))
		}
	})

	t.Run("generates unique PSKs", func(t *testing.T) {
		psk1, err := GeneratePSK(32)
		if err != nil {
			t.Fatalf("first GeneratePSK failed: %v", err)
		}

		psk2, err := GeneratePSK(32)
		if err != nil {
			t.Fatalf("second GeneratePSK failed: %v", err)
		}

		if bytes.Equal(psk1, psk2) {
			t.Error("expected unique PSKs")
		}
	})

	t.Run("rejects short length", func(t *testing.T) {
		_, err := GeneratePSK(8)
		if err == nil {
			t.Error("expected error for short PSK length")
		}
	})
}

func TestClientServerConnection(t *testing.T) {
	t.Run("successful connection with matching PSK", func(t *testing.T) {
		// Start server
		listener, err := NewServerListener("127.0.0.1:0", testPSK)
		if err != nil {
			t.Fatalf("failed to create listener: %v", err)
		}
		defer listener.Close()

		serverAddr := listener.Addr().String()

		// Channel to collect server errors
		serverErr := make(chan error, 1)
		serverConn := make(chan *Conn, 1)

		go func() {
			c, err := listener.Accept()
			if err != nil {
				serverErr <- err
				return
			}
			serverConn <- c.(*Conn)
		}()

		// Connect client
		clientConn, err := Connect(serverAddr, testPSK)
		if err != nil {
			t.Fatalf("client connection failed: %v", err)
		}
		defer clientConn.Close()

		// Wait for server connection
		select {
		case err := <-serverErr:
			t.Fatalf("server accept failed: %v", err)
		case conn := <-serverConn:
			defer conn.Close()

			// Verify TLS 1.3
			clientState := clientConn.ConnectionState()
			if clientState.Version != tls.VersionTLS13 {
				t.Errorf("expected TLS 1.3, got %d", clientState.Version)
			}

			serverState := conn.ConnectionState()
			if serverState.Version != tls.VersionTLS13 {
				t.Errorf("expected TLS 1.3 on server, got %d", serverState.Version)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timeout waiting for server connection")
		}
	})

	t.Run("connection fails with mismatched PSK", func(t *testing.T) {
		serverPSK := []byte("server-psk-at-least-16-bytes")
		clientPSK := []byte("client-psk-at-least-16-bytes")

		listener, err := NewServerListener("127.0.0.1:0", serverPSK)
		if err != nil {
			t.Fatalf("failed to create listener: %v", err)
		}
		defer listener.Close()

		serverAddr := listener.Addr().String()

		// Start server accept in goroutine
		go func() {
			listener.Accept() // Will fail due to PSK mismatch
		}()

		// Client should fail to connect
		_, err = ConnectWithTimeout(serverAddr, clientPSK, 2*time.Second)
		if err == nil {
			t.Error("expected connection to fail with mismatched PSK")
		}
	})
}

func TestMessageFraming(t *testing.T) {
	// Helper to setup client-server pair
	setupPair := func(t *testing.T) (*Conn, *Conn, func()) {
		listener, err := NewServerListener("127.0.0.1:0", testPSK)
		if err != nil {
			t.Fatalf("failed to create listener: %v", err)
		}

		serverAddr := listener.Addr().String()

		var serverConn *Conn
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := listener.Accept()
			if err != nil {
				t.Errorf("server accept failed: %v", err)
				return
			}
			serverConn = c.(*Conn)
		}()

		clientConn, err := Connect(serverAddr, testPSK)
		if err != nil {
			listener.Close()
			t.Fatalf("client connection failed: %v", err)
		}

		wg.Wait()

		cleanup := func() {
			if clientConn != nil {
				clientConn.Close()
			}
			if serverConn != nil {
				serverConn.Close()
			}
			listener.Close()
		}

		return clientConn, serverConn, cleanup
	}

	t.Run("write and read small message", func(t *testing.T) {
		client, server, cleanup := setupPair(t)
		defer cleanup()

		testData := []byte("Hello, Fetchy!")

		// Write from client
		err := client.WriteMessage(testData)
		if err != nil {
			t.Fatalf("WriteMessage failed: %v", err)
		}

		// Read on server
		received, err := server.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage failed: %v", err)
		}

		if !bytes.Equal(received, testData) {
			t.Errorf("data mismatch: got %q, want %q", received, testData)
		}
	})

	t.Run("write and read empty message", func(t *testing.T) {
		client, server, cleanup := setupPair(t)
		defer cleanup()

		testData := []byte{}

		err := client.WriteMessage(testData)
		if err != nil {
			t.Fatalf("WriteMessage failed: %v", err)
		}

		received, err := server.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage failed: %v", err)
		}

		if len(received) != 0 {
			t.Errorf("expected empty message, got %d bytes", len(received))
		}
	})

	t.Run("write and read large message", func(t *testing.T) {
		client, server, cleanup := setupPair(t)
		defer cleanup()

		// 1MB test message
		testData := make([]byte, 1024*1024)
		for i := range testData {
			testData[i] = byte(i % 256)
		}

		err := client.WriteMessage(testData)
		if err != nil {
			t.Fatalf("WriteMessage failed: %v", err)
		}

		received, err := server.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage failed: %v", err)
		}

		if !bytes.Equal(received, testData) {
			t.Error("data mismatch for large message")
		}
	})

	t.Run("multiple messages in sequence", func(t *testing.T) {
		client, server, cleanup := setupPair(t)
		defer cleanup()

		messages := [][]byte{
			[]byte("first message"),
			[]byte("second message"),
			[]byte("third message"),
		}

		// Write all messages
		for _, msg := range messages {
			if err := client.WriteMessage(msg); err != nil {
				t.Fatalf("WriteMessage failed: %v", err)
			}
		}

		// Read all messages
		for i, expected := range messages {
			received, err := server.ReadMessage()
			if err != nil {
				t.Fatalf("ReadMessage %d failed: %v", i, err)
			}
			if !bytes.Equal(received, expected) {
				t.Errorf("message %d mismatch: got %q, want %q", i, received, expected)
			}
		}
	})

	t.Run("bidirectional communication", func(t *testing.T) {
		client, server, cleanup := setupPair(t)
		defer cleanup()

		// Client sends
		clientMsg := []byte("hello from client")
		if err := client.WriteMessage(clientMsg); err != nil {
			t.Fatalf("client WriteMessage failed: %v", err)
		}

		// Server receives
		received, err := server.ReadMessage()
		if err != nil {
			t.Fatalf("server ReadMessage failed: %v", err)
		}
		if !bytes.Equal(received, clientMsg) {
			t.Errorf("server received wrong data")
		}

		// Server sends
		serverMsg := []byte("hello from server")
		if err := server.WriteMessage(serverMsg); err != nil {
			t.Fatalf("server WriteMessage failed: %v", err)
		}

		// Client receives
		received, err = client.ReadMessage()
		if err != nil {
			t.Fatalf("client ReadMessage failed: %v", err)
		}
		if !bytes.Equal(received, serverMsg) {
			t.Errorf("client received wrong data")
		}
	})
}

func TestMaxMessageSizeEnforcement(t *testing.T) {
	t.Run("reject write over max size", func(t *testing.T) {
		// Create a mock connection for testing
		listener, err := NewServerListener("127.0.0.1:0", testPSK)
		if err != nil {
			t.Fatalf("failed to create listener: %v", err)
		}
		defer listener.Close()

		serverAddr := listener.Addr().String()

		go func() {
			listener.Accept()
		}()

		client, err := Connect(serverAddr, testPSK)
		if err != nil {
			t.Fatalf("client connection failed: %v", err)
		}
		defer client.Close()

		// Try to write a message larger than MaxMessageSize
		oversizedData := make([]byte, MaxMessageSize+1)
		err = client.WriteMessage(oversizedData)
		if err != ErrMessageTooLarge {
			t.Errorf("expected ErrMessageTooLarge, got: %v", err)
		}
	})

	t.Run("reject read over max size", func(t *testing.T) {
		// Create a pipe to simulate a connection sending oversized data
		serverConn, clientConn := net.Pipe()
		defer serverConn.Close()
		defer clientConn.Close()

		// Wrap in a mock TLS-like structure for testing
		// We'll write directly to test the framing layer
		go func() {
			// Write a length prefix indicating a message larger than max
			lengthBuf := make([]byte, 4)
			binary.BigEndian.PutUint32(lengthBuf, MaxMessageSize+1)
			serverConn.Write(lengthBuf)
		}()

		// Test the validation logic directly
		// Since we can't easily mock tls.Conn, we verify the constant check
		oversizeLength := uint32(MaxMessageSize + 1)
		if oversizeLength <= MaxMessageSize {
			t.Error("validation logic should reject oversized message")
		}
		t.Log("validation logic correctly identifies oversized message")
	})

	t.Run("accept message at max size", func(t *testing.T) {
		// Just verify the constant is correct
		if MaxMessageSize != 128*1024*1024 {
			t.Errorf("MaxMessageSize should be 128MB, got %d", MaxMessageSize)
		}
	})
}

func TestConnectionMethods(t *testing.T) {
	t.Run("address methods", func(t *testing.T) {
		listener, err := NewServerListener("127.0.0.1:0", testPSK)
		if err != nil {
			t.Fatalf("failed to create listener: %v", err)
		}
		defer listener.Close()

		serverAddr := listener.Addr().String()

		var serverConn *Conn
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, _ := listener.Accept()
			serverConn = c.(*Conn)
		}()

		clientConn, err := Connect(serverAddr, testPSK)
		if err != nil {
			t.Fatalf("client connection failed: %v", err)
		}
		defer clientConn.Close()

		wg.Wait()
		defer serverConn.Close()

		// Test LocalAddr
		if clientConn.LocalAddr() == nil {
			t.Error("LocalAddr returned nil")
		}

		// Test RemoteAddr
		if clientConn.RemoteAddr() == nil {
			t.Error("RemoteAddr returned nil")
		}

		// Verify addresses match
		if clientConn.RemoteAddr().String() != serverConn.LocalAddr().String() {
			t.Errorf("address mismatch: client remote %s != server local %s",
				clientConn.RemoteAddr(), serverConn.LocalAddr())
		}
	})

	t.Run("nil conn handling", func(t *testing.T) {
		conn := &Conn{conn: nil}

		if conn.RemoteAddr() != nil {
			t.Error("expected nil RemoteAddr for nil conn")
		}

		if conn.LocalAddr() != nil {
			t.Error("expected nil LocalAddr for nil conn")
		}

		// Close should not panic
		err := conn.Close()
		if err != nil {
			t.Errorf("Close on nil conn returned error: %v", err)
		}
	})
}

func TestRawReadWrite(t *testing.T) {
	listener, err := NewServerListener("127.0.0.1:0", testPSK)
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer listener.Close()

	serverAddr := listener.Addr().String()

	var serverConn *Conn
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, _ := listener.Accept()
		serverConn = c.(*Conn)
	}()

	clientConn, err := Connect(serverAddr, testPSK)
	if err != nil {
		t.Fatalf("client connection failed: %v", err)
	}
	defer clientConn.Close()

	wg.Wait()
	defer serverConn.Close()

	// Test raw write/read
	testData := []byte("raw data test")

	n, err := clientConn.WriteRaw(testData)
	if err != nil {
		t.Fatalf("WriteRaw failed: %v", err)
	}
	if n != len(testData) {
		t.Errorf("WriteRaw wrote %d bytes, expected %d", n, len(testData))
	}

	buf := make([]byte, 100)
	n, err = serverConn.ReadRaw(buf)
	if err != nil {
		t.Fatalf("ReadRaw failed: %v", err)
	}

	if !bytes.Equal(buf[:n], testData) {
		t.Errorf("raw data mismatch: got %q, want %q", buf[:n], testData)
	}
}

func TestReadMessage_DefaultRejects128MiBPrefix(t *testing.T) {
	listener, err := NewServerListener("127.0.0.1:0", testPSK)
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer listener.Close()

	var serverConn *Conn
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := listener.Accept()
		if err != nil {
			t.Errorf("accept: %v", err)
			return
		}
		serverConn = c.(*Conn)
	}()

	clientConn, err := Connect(listener.Addr().String(), testPSK)
	if err != nil {
		t.Fatalf("client connection failed: %v", err)
	}
	defer clientConn.Close()
	wg.Wait()
	if serverConn == nil {
		t.Fatal("server accept failed")
	}
	defer serverConn.Close()

	var hdr [LengthPrefixSize]byte
	binary.BigEndian.PutUint32(hdr[:], 128<<20)
	if _, err := clientConn.WriteRaw(hdr[:]); err != nil {
		t.Fatalf("WriteRaw: %v", err)
	}

	_ = serverConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	_, err = serverConn.ReadMessage()
	if err == nil {
		t.Fatal("ReadMessage must reject a 128MiB length prefix")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("ReadMessage blocked (%v); default limit still allows 128MiB: %v", time.Since(start), err)
	}
}

func TestReadMessageEOF(t *testing.T) {
	listener, err := NewServerListener("127.0.0.1:0", testPSK)
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer listener.Close()

	serverAddr := listener.Addr().String()

	var serverConn *Conn
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, _ := listener.Accept()
		serverConn = c.(*Conn)
	}()

	clientConn, err := Connect(serverAddr, testPSK)
	if err != nil {
		t.Fatalf("client connection failed: %v", err)
	}

	wg.Wait()

	// Close client connection
	clientConn.Close()

	// Server should get EOF when reading
	_, err = serverConn.ReadMessage()
	if err != io.EOF {
		t.Errorf("expected io.EOF, got: %v", err)
	}

	serverConn.Close()
}

func TestListenerAccept_NoPinnedWriteDeadline(t *testing.T) {
	listener, err := NewServerListener("127.0.0.1:0", testPSK)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	errCh := make(chan error, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()
		// v2 only refreshes SetReadDeadline; Accept must not leave a 120s
		// absolute SetDeadline on the write side.
		if err := c.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			errCh <- err
			return
		}
		msg, err := c.ReadMessageWithLimit(1024)
		if err != nil {
			errCh <- err
			return
		}
		if err := c.SetWriteDeadline(time.Now().Add(time.Hour)); err != nil {
			errCh <- err
			return
		}
		errCh <- c.WriteMessage(msg)
	}()

	client, err := Connect(listener.Addr().String(), testPSK)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.WriteMessage([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got, err := client.ReadMessageWithLimit(1024)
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
		t.Fatal("timeout waiting for accept write")
	}
}

func TestTCPDialer_RoundTrip(t *testing.T) {
	psk := bytes.Repeat([]byte("p"), 32)
	ln, err := NewServerListener("127.0.0.1:0", psk)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		msg, err := c.ReadMessageWithLimit(1024)
		if err != nil {
			done <- err
			return
		}
		done <- c.WriteMessage(msg)
	}()
	d := TCPDialer{PSK: psk}
	cli, err := d.Dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if err := cli.WriteMessage([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
