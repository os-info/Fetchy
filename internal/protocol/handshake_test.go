package protocol

import (
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/transport"
)

// testPSK is used for test TLS connections
var testPSK = []byte("test-secret-key-32-bytes-long!!")

func TestHandshakeSuccess(t *testing.T) {
	// Start a server listener
	listener, err := transport.NewServerListener("127.0.0.1:0", testPSK)
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer listener.Close()

	serverAddr := listener.Addr().String()

	// Channel to communicate results from server goroutine
	type serverResult struct {
		clientID  string
		sessionID string
		err       error
	}
	serverDone := make(chan serverResult, 1)

	// Run server handshake in goroutine
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- serverResult{err: err}
			return
		}
		defer conn.Close()

		hs := NewHandshaker(conn)
		clientID, sessionID, err := hs.ServerHandshake()
		serverDone <- serverResult{clientID: clientID, sessionID: sessionID, err: err}
	}()

	// Client connects and performs handshake
	clientConn, err := transport.Connect(serverAddr, testPSK)
	if err != nil {
		t.Fatalf("client failed to connect: %v", err)
	}
	defer clientConn.Close()

	clientHS := NewHandshaker(clientConn)
	sessionID, _, _, _, err := clientHS.ClientHandshake("test-client-id", 4<<20, 256<<10, 4)
	if err != nil {
		t.Fatalf("client handshake failed: %v", err)
	}

	if sessionID == "" {
		t.Error("expected non-empty session ID")
	}

	// Wait for server result
	select {
	case result := <-serverDone:
		if result.err != nil {
			t.Fatalf("server handshake failed: %v", result.err)
		}
		if result.clientID != "test-client-id" {
			t.Errorf("expected client ID 'test-client-id', got '%s'", result.clientID)
		}
		if result.sessionID != sessionID {
			t.Errorf("session ID mismatch: client got '%s', server got '%s'", sessionID, result.sessionID)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server handshake timed out")
	}
}

func TestHandshakeVersionMismatch(t *testing.T) {
	listener, err := transport.NewServerListener("127.0.0.1:0", testPSK)
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer listener.Close()

	serverAddr := listener.Addr().String()

	serverDone := make(chan error, 1)

	// Run server handshake
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()

		hs := NewHandshaker(conn)
		_, _, err = hs.ServerHandshake()
		serverDone <- err
	}()

	// Client connects
	clientConn, err := transport.Connect(serverAddr, testPSK)
	if err != nil {
		t.Fatalf("client failed to connect: %v", err)
	}
	defer clientConn.Close()

	// Manually send a handshake request with wrong version but valid nonce
	hs := NewHandshaker(clientConn)
	nonce := make([]byte, 32)
	rand.Read(nonce)
	req := &HandshakeRequest{
		ProtocolVersion: 99, // Wrong version
		ClientID:        "test-client",
		ClientNonce:     hex.EncodeToString(nonce),
	}
	if err := hs.sendMessage(MsgHandshakeRequest, req); err != nil {
		t.Fatalf("failed to send handshake request: %v", err)
	}

	// Receive response
	msg, err := hs.receiveMessage()
	if err != nil {
		t.Fatalf("failed to receive response: %v", err)
	}

	resp, ok := msg.Payload.(*HandshakeResponse)
	if !ok {
		t.Fatal("expected HandshakeResponse payload")
	}

	if resp.Accepted {
		t.Error("expected handshake to be rejected due to version mismatch")
	}

	if resp.Reason == "" {
		t.Error("expected rejection reason")
	}

	// Wait for server to complete
	select {
	case err := <-serverDone:
		if err == nil {
			t.Error("expected server to return an error for version mismatch")
		}
		pe, ok := GetProtocolError(err)
		if !ok {
			t.Errorf("expected ProtocolError, got: %v", err)
		} else if pe.Code != ErrCodeVersionMismatch {
			t.Errorf("expected ErrCodeVersionMismatch, got: %v", pe.Code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server handshake timed out")
	}
}

func TestSessionCreation(t *testing.T) {
	listener, err := transport.NewServerListener("127.0.0.1:0", testPSK)
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer listener.Close()

	serverAddr := listener.Addr().String()

	serverDone := make(chan *Session, 1)

	// Server accepts and creates session
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			t.Logf("server accept error: %v", err)
			serverDone <- nil
			return
		}

		hs := NewHandshaker(conn)
		clientID, sessionID, err := hs.ServerHandshake()
		if err != nil {
			t.Logf("server handshake error: %v", err)
			conn.Close()
			serverDone <- nil
			return
		}

		session := NewSession(sessionID, clientID, conn)
		serverDone <- session
	}()

	// Client connects and creates session
	clientConn, err := transport.Connect(serverAddr, testPSK)
	if err != nil {
		t.Fatalf("client failed to connect: %v", err)
	}

	clientHS := NewHandshaker(clientConn)
	sessionID, _, _, _, err := clientHS.ClientHandshake("session-test-client", 4<<20, 256<<10, 4)
	if err != nil {
		clientConn.Close()
		t.Fatalf("client handshake failed: %v", err)
	}

	clientSession := NewSession(sessionID, "session-test-client", clientConn)
	defer clientSession.Close()

	// Verify client session
	if clientSession.ID == "" {
		t.Error("client session ID should not be empty")
	}
	if clientSession.ClientID != "session-test-client" {
		t.Errorf("expected client ID 'session-test-client', got '%s'", clientSession.ClientID)
	}
	if clientSession.CreatedAt.IsZero() {
		t.Error("session CreatedAt should not be zero")
	}

	// Wait for server session
	select {
	case serverSession := <-serverDone:
		if serverSession == nil {
			t.Fatal("server failed to create session")
		}
		defer serverSession.Close()

		if serverSession.ID != clientSession.ID {
			t.Errorf("session ID mismatch: client '%s', server '%s'", clientSession.ID, serverSession.ID)
		}
		if serverSession.ClientID != "session-test-client" {
			t.Errorf("expected client ID 'session-test-client', got '%s'", serverSession.ClientID)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server session creation timed out")
	}
}

func TestSessionSendReceiveMessage(t *testing.T) {
	listener, err := transport.NewServerListener("127.0.0.1:0", testPSK)
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer listener.Close()

	serverAddr := listener.Addr().String()

	type msgResult struct {
		msg *Message
		err error
	}
	serverRecv := make(chan msgResult, 1)

	// Server accepts, handshakes, and waits for a message
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverRecv <- msgResult{err: err}
			return
		}

		hs := NewHandshaker(conn)
		clientID, sessionID, err := hs.ServerHandshake()
		if err != nil {
			conn.Close()
			serverRecv <- msgResult{err: err}
			return
		}

		session := NewSession(sessionID, clientID, conn)
		defer session.Close()

		msg, err := session.ReceiveMessage()
		serverRecv <- msgResult{msg: msg, err: err}
	}()

	// Client connects and sends a message
	clientConn, err := transport.Connect(serverAddr, testPSK)
	if err != nil {
		t.Fatalf("client failed to connect: %v", err)
	}

	clientHS := NewHandshaker(clientConn)
	sessionID, _, _, _, err := clientHS.ClientHandshake("msg-test-client", 4<<20, 256<<10, 4)
	if err != nil {
		clientConn.Close()
		t.Fatalf("client handshake failed: %v", err)
	}

	clientSession := NewSession(sessionID, "msg-test-client", clientConn)
	defer clientSession.Close()

	// Send a chunk ack message
	testMsg := &Message{
		Type: MsgChunkAck,
		Payload: &ChunkAck{
			FileIndex:  1,
			ChunkIndex: 42,
			Success:    true,
		},
	}

	if err := clientSession.SendMessage(testMsg); err != nil {
		t.Fatalf("failed to send message: %v", err)
	}

	// Wait for server to receive
	select {
	case result := <-serverRecv:
		if result.err != nil {
			t.Fatalf("server receive error: %v", result.err)
		}
		if result.msg.Type != MsgChunkAck {
			t.Errorf("expected message type %d, got %d", MsgChunkAck, result.msg.Type)
		}
		ack, ok := result.msg.Payload.(*ChunkAck)
		if !ok {
			t.Fatal("expected ChunkAck payload")
		}
		if ack.FileIndex != 1 || ack.ChunkIndex != 42 || !ack.Success {
			t.Errorf("unexpected ack values: %+v", ack)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server receive timed out")
	}
}

func TestServerHandshake_RejectsV1(t *testing.T) {
	listener, err := transport.NewServerListener("127.0.0.1:0", testPSK)
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer listener.Close()

	serverAddr := listener.Addr().String()
	serverDone := make(chan error, 1)

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()

		hs := NewHandshaker(conn)
		_, _, err = hs.ServerHandshake()
		serverDone <- err
	}()

	clientConn, err := transport.Connect(serverAddr, testPSK)
	if err != nil {
		t.Fatalf("client failed to connect: %v", err)
	}
	defer clientConn.Close()

	hs := NewHandshaker(clientConn)
	nonce := make([]byte, 32)
	rand.Read(nonce)
	req := &HandshakeRequest{
		ProtocolVersion: 1,
		ClientID:        "test-client",
		ClientNonce:     hex.EncodeToString(nonce),
	}
	if err := hs.sendMessage(MsgHandshakeRequest, req); err != nil {
		t.Fatalf("failed to send handshake request: %v", err)
	}

	msg, err := hs.receiveMessage()
	if err != nil {
		t.Fatalf("failed to receive response: %v", err)
	}

	resp, ok := msg.Payload.(*HandshakeResponse)
	if !ok {
		t.Fatal("expected HandshakeResponse payload")
	}

	if resp.Accepted {
		t.Error("expected handshake to be rejected due to version mismatch")
	}
	if resp.Reason != "protocol version mismatch" {
		t.Errorf("expected reason %q, got %q", "protocol version mismatch", resp.Reason)
	}

	select {
	case err := <-serverDone:
		if err == nil {
			t.Error("expected server to return an error for version mismatch")
		}
		pe, ok := GetProtocolError(err)
		if !ok {
			t.Errorf("expected ProtocolError, got: %v", err)
		} else if pe.Code != ErrCodeVersionMismatch {
			t.Errorf("expected ErrCodeVersionMismatch, got: %v", pe.Code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server handshake timed out")
	}
}

func TestClientHandshake_AdvertisesPieceParams(t *testing.T) {
	listener, err := transport.NewServerListener("127.0.0.1:0", testPSK)
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer listener.Close()

	serverAddr := listener.Addr().String()

	const (
		wantPiece = uint32(4 << 20)
		wantBlock = uint32(256 << 10)
		wantConns = uint8(4)
	)

	type serverResult struct {
		req *HandshakeRequest
		err error
	}
	serverDone := make(chan serverResult, 1)

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- serverResult{err: err}
			return
		}
		defer conn.Close()

		hs := NewHandshaker(conn)
		msg, err := hs.receiveMessage()
		if err != nil {
			serverDone <- serverResult{err: err}
			return
		}
		req, ok := msg.Payload.(*HandshakeRequest)
		if !ok {
			serverDone <- serverResult{err: err}
			return
		}

		nonce := make([]byte, 32)
		rand.Read(nonce)
		resp := &HandshakeResponse{
			ProtocolVersion: ProtocolVersion,
			Accepted:        true,
			SessionID:       "test-session",
			ServerNonce:     hex.EncodeToString(nonce),
			PieceSize:       req.PieceSize,
			BlockSize:       req.BlockSize,
			MaxConnections:  req.MaxConnections,
		}
		if err := hs.sendMessage(MsgHandshakeResponse, resp); err != nil {
			serverDone <- serverResult{req: req, err: err}
			return
		}
		serverDone <- serverResult{req: req}
	}()

	clientConn, err := transport.Connect(serverAddr, testPSK)
	if err != nil {
		t.Fatalf("client failed to connect: %v", err)
	}
	defer clientConn.Close()

	clientHS := NewHandshaker(clientConn)
	sessionID, acceptedPiece, acceptedBlock, acceptedConns, err := clientHS.ClientHandshake("c", wantPiece, wantBlock, wantConns)
	if err != nil {
		t.Fatalf("client handshake failed: %v", err)
	}
	if sessionID == "" {
		t.Error("expected non-empty session ID")
	}
	if acceptedPiece != wantPiece {
		t.Errorf("acceptedPiece = %d, want %d", acceptedPiece, wantPiece)
	}
	if acceptedBlock != wantBlock {
		t.Errorf("acceptedBlock = %d, want %d", acceptedBlock, wantBlock)
	}
	if acceptedConns != wantConns {
		t.Errorf("acceptedConns = %d, want %d", acceptedConns, wantConns)
	}

	select {
	case result := <-serverDone:
		if result.err != nil {
			t.Fatalf("server error: %v", result.err)
		}
		if result.req.PieceSize != wantPiece {
			t.Errorf("request PieceSize = %d, want %d", result.req.PieceSize, wantPiece)
		}
		if result.req.BlockSize != wantBlock {
			t.Errorf("request BlockSize = %d, want %d", result.req.BlockSize, wantBlock)
		}
		if result.req.MaxConnections != wantConns {
			t.Errorf("request MaxConnections = %d, want %d", result.req.MaxConnections, wantConns)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server handshake timed out")
	}
}
