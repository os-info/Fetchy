package protocol

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/os-info/Fetchy/internal/transport"
)

const (
	// ProtocolVersion is the current protocol version
	ProtocolVersion uint8 = 2

	defaultPieceSize uint32 = 4 << 20
	defaultBlockSize uint32 = 256 << 10
	defaultMaxConns  uint8  = 4
	minPieceSize     uint32 = 256 << 10
	maxPieceSize     uint32 = 16 << 20
	minBlockSize     uint32 = 16 << 10
	maxBlockSize     uint32 = 1 << 20
	minMaxConns      uint8  = 1
	maxMaxConns      uint8  = 16
)

func isPowerOfTwo(n uint32) bool {
	return n > 0 && n&(n-1) == 0
}

// acceptPieceParams fills zeros with defaults and validates piece/block/max-conns.
func acceptPieceParams(piece, block uint32, maxConns uint8) (uint32, uint32, uint8, bool) {
	if piece == 0 {
		piece = defaultPieceSize
	}
	if block == 0 {
		block = defaultBlockSize
	}
	if maxConns == 0 {
		maxConns = defaultMaxConns
	}
	if !isPowerOfTwo(piece) || piece < minPieceSize || piece > maxPieceSize {
		return 0, 0, 0, false
	}
	if !isPowerOfTwo(block) || block < minBlockSize || block > maxBlockSize {
		return 0, 0, 0, false
	}
	if block > piece {
		return 0, 0, 0, false
	}
	if maxConns < minMaxConns || maxConns > maxMaxConns {
		return 0, 0, 0, false
	}
	return piece, block, maxConns, true
}

// Handshaker handles the protocol handshake over a framed transport connection
type Handshaker struct {
	conn          transport.Framer
	maxConns      uint8
	op, path      string
	listing       []DepotEntry
	holdResponse  bool
	pendingAccept *HandshakeResponse
	pieceSize     uint32
	blockSize     uint32
	wantFeatures  DataFeatures // client: asked for in the next ClientHandshake
	features      DataFeatures // negotiated (both sides)
	offer         []string     // features this side offers; see SetFeatures
	peerFeatures  []string     // features negotiated with the peer
}

// RequestFeatures makes the next ClientHandshake ask for optional data
// frames. Without it the request carries no feature fields.
func (h *Handshaker) RequestFeatures(f DataFeatures) { h.wantFeatures = f }

// Features returns the data frames agreed by the last handshake.
func (h *Handshaker) Features() DataFeatures { return h.features }

// MaxConnections returns the accepted max_connections from the last successful
// ServerHandshake (default 4).
func (h *Handshaker) MaxConnections() uint8 {
	if h.maxConns == 0 {
		return defaultMaxConns
	}
	return h.maxConns
}

// NewHandshaker creates a new Handshaker for the given connection
func NewHandshaker(conn transport.Framer) *Handshaker {
	return &Handshaker{conn: conn, offer: append([]string(nil), SupportedFeatures...)}
}

// SetFeatures replaces the features this side offers (nil offers none, which
// makes this side look like an older build to the peer).
func (h *Handshaker) SetFeatures(f []string) { h.offer = append([]string(nil), f...) }

// PeerFeatures returns the features negotiated in the last handshake: on the
// client, what the server answered; on the server, what both sides offer.
func (h *Handshaker) PeerFeatures() []string { return append([]string(nil), h.peerFeatures...) }

// Negotiated reports whether feature f was agreed in the last handshake.
func (h *Handshaker) Negotiated(f string) bool { return HasFeature(h.peerFeatures, f) }

// SetGet marks the next ClientHandshake as a depot pull. Empty path lists.
func (h *Handshaker) SetGet(path string) {
	h.op = "get"
	h.path = path
}

// HoldResponse stops ServerHandshake from sending Accept so the receiver
// can reject get when --depot is unset or fill a listing first.
func (h *Handshaker) HoldResponse() { h.holdResponse = true }

func (h *Handshaker) Op() string            { return h.op }
func (h *Handshaker) Path() string          { return h.path }
func (h *Handshaker) Listing() []DepotEntry { return h.listing }
func (h *Handshaker) PieceSize() uint32     { return h.pieceSize }
func (h *Handshaker) BlockSize() uint32     { return h.blockSize }

// sanitizeForLog replaces non-printable and non-ASCII characters with underscores (L3).
func sanitizeForLog(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 32 && r < 127 {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	return b.String()
}

// ClientHandshake performs the sender-side handshake.
// Returns session ID and the piece/block/connection sizes accepted by the server.
func (h *Handshaker) ClientHandshake(clientID string, pieceSize, blockSize uint32, maxConns uint8) (sessionID string, acceptedPiece, acceptedBlock uint32, acceptedConns uint8, err error) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return "", 0, 0, 0, fmt.Errorf("failed to generate client nonce: %w", err)
	}

	// Send handshake request
	req := &HandshakeRequest{
		ProtocolVersion: ProtocolVersion,
		ClientID:        clientID,
		ClientNonce:     hex.EncodeToString(nonce),
		PieceSize:       pieceSize,
		BlockSize:       blockSize,
		MaxConnections:  maxConns,
		Op:              h.op,
		Path:            h.path,
		Features:        h.offer,
	}
	if h.wantFeatures.LZ4 {
		req.SupportedCompression = []CompressionType{CompressionLZ4}
	}
	req.ZeroBlocks = h.wantFeatures.ZeroBlocks

	if err := h.sendMessage(MsgHandshakeRequest, req); err != nil {
		return "", 0, 0, 0, fmt.Errorf("failed to send handshake request: %w", err)
	}

	// Receive handshake response
	msg, err := h.receiveMessage()
	if err != nil {
		return "", 0, 0, 0, fmt.Errorf("failed to receive handshake response: %w", err)
	}

	if msg.Type != MsgHandshakeResponse {
		return "", 0, 0, 0, fmt.Errorf("unexpected message type during handshake")
	}

	resp, ok := msg.Payload.(*HandshakeResponse)
	if !ok {
		return "", 0, 0, 0, fmt.Errorf("invalid handshake response payload")
	}

	if !resp.Accepted {
		return "", 0, 0, 0, NewProtocolError(ErrCodeAuthFailed, resp.Reason, true)
	}

	if len(resp.ServerNonce) != 64 {
		return "", 0, 0, 0, fmt.Errorf("invalid server nonce length")
	}
	if _, err := hex.DecodeString(resp.ServerNonce); err != nil {
		return "", 0, 0, 0, fmt.Errorf("invalid server nonce format")
	}

	h.listing = resp.Listing
	// Only what was asked for and granted; a peer cannot switch on a
	// frame the sender did not request.
	h.features = DataFeatures{
		LZ4:        h.wantFeatures.LZ4 && resp.SelectedCompression == CompressionLZ4,
		ZeroBlocks: h.wantFeatures.ZeroBlocks && resp.ZeroBlocks,
	}
	// Only keep features this side offered: a server cannot opt us in.
	h.peerFeatures = intersectFeatures(h.offer, resp.Features)
	return resp.SessionID, resp.PieceSize, resp.BlockSize, resp.MaxConnections, nil
}

// ServerHandshake performs the receiver-side handshake
// Returns client ID and session ID on success
func (h *Handshaker) ServerHandshake() (clientID string, sessionID string, err error) {
	// SECURITY: Set 30-second timeout for application handshake (H2 — HIGH).
	h.conn.SetReadDeadline(time.Now().Add(30 * time.Second))

	// Receive handshake request
	msg, err := h.receiveMessage()
	if err != nil {
		return "", "", fmt.Errorf("failed to receive handshake request: %w", err)
	}
	return h.finishServerHandshake(msg)
}

// ServerHandshakeFrom completes the server handshake using an already-read frame.
func (h *Handshaker) ServerHandshakeFrom(data []byte) (clientID string, sessionID string, err error) {
	h.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	msg, err := decodeControlMessage(data)
	if err != nil {
		return "", "", fmt.Errorf("failed to receive handshake request: %w", err)
	}
	return h.finishServerHandshake(msg)
}

func (h *Handshaker) finishServerHandshake(msg *Message) (clientID string, sessionID string, err error) {
	if msg.Type != MsgHandshakeRequest {
		return "", "", fmt.Errorf("unexpected message during handshake")
	}

	req, ok := msg.Payload.(*HandshakeRequest)
	if !ok {
		return "", "", fmt.Errorf("invalid handshake request payload")
	}

	// SECURITY: Sanitize ClientID — truncate to 256 chars, strip control characters (L3 — LOW).
	if len(req.ClientID) > 256 {
		req.ClientID = req.ClientID[:256]
	}
	req.ClientID = sanitizeForLog(req.ClientID)

	if len(req.ClientNonce) != 64 { // 32 bytes hex-encoded; wire compatibility
		resp := &HandshakeResponse{
			ProtocolVersion: ProtocolVersion,
			Accepted:        false,
			Reason:          "invalid handshake parameters",
		}
		h.sendMessage(MsgHandshakeResponse, resp)
		return "", "", NewProtocolError(ErrCodeAuthFailed, "invalid client nonce length", true)
	}

	if _, err := hex.DecodeString(req.ClientNonce); err != nil {
		resp := &HandshakeResponse{
			ProtocolVersion: ProtocolVersion,
			Accepted:        false,
			Reason:          "invalid handshake parameters",
		}
		h.sendMessage(MsgHandshakeResponse, resp)
		return "", "", NewProtocolError(ErrCodeAuthFailed, "invalid client nonce format", true)
	}

	// Validate protocol version
	if req.ProtocolVersion != ProtocolVersion {
		// SECURITY: Generic error message to client, detailed log server-side (L2 — LOW).
		resp := &HandshakeResponse{
			ProtocolVersion: ProtocolVersion,
			Accepted:        false,
			Reason:          "protocol version mismatch",
		}
		h.sendMessage(MsgHandshakeResponse, resp)
		log.Printf("handshake rejected: client version %d, server version %d", req.ProtocolVersion, ProtocolVersion)
		return "", "", NewProtocolError(ErrCodeVersionMismatch, "protocol version mismatch", true)
	}

	pieceSize, blockSize, maxConns, ok := acceptPieceParams(req.PieceSize, req.BlockSize, req.MaxConnections)
	if !ok {
		resp := &HandshakeResponse{
			ProtocolVersion: ProtocolVersion,
			Accepted:        false,
			Reason:          "invalid piece/block parameters",
		}
		h.sendMessage(MsgHandshakeResponse, resp)
		return "", "", NewProtocolError(ErrCodeAuthFailed, "invalid piece/block parameters", true)
	}
	h.maxConns = maxConns
	h.pieceSize = pieceSize
	h.blockSize = blockSize
	h.op = strings.TrimSpace(req.Op)
	h.path = req.Path
	if h.op != "" && h.op != "send" && h.op != "get" {
		resp := &HandshakeResponse{
			ProtocolVersion: ProtocolVersion,
			Accepted:        false,
			Reason:          "invalid handshake parameters",
		}
		h.sendMessage(MsgHandshakeResponse, resp)
		return "", "", NewProtocolError(ErrCodeAuthFailed, "invalid op", true)
	}

	// Generate session ID
	sessionID = uuid.New().String()

	serverNonce := make([]byte, 32)
	if _, err := rand.Read(serverNonce); err != nil {
		return "", "", fmt.Errorf("failed to generate server nonce: %w", err)
	}

	// Optional data frames: grant what the client asked for and this
	// build understands. Nothing asked, nothing added to the response.
	h.features = DataFeatures{ZeroBlocks: req.ZeroBlocks}
	for _, c := range req.SupportedCompression {
		if c == CompressionLZ4 {
			h.features.LZ4 = true
		}
	}

	// Send handshake response
	resp := &HandshakeResponse{
		ProtocolVersion: ProtocolVersion,
		Accepted:        true,
		SessionID:       sessionID,
		ServerNonce:     hex.EncodeToString(serverNonce),
		PieceSize:       pieceSize,
		BlockSize:       blockSize,
		MaxConnections:  maxConns,
		ZeroBlocks:      h.features.ZeroBlocks,
	}
	if h.features.LZ4 {
		resp.SupportedCompression = []CompressionType{CompressionLZ4}
		resp.SelectedCompression = CompressionLZ4
	}
	h.peerFeatures = intersectFeatures(h.offer, req.Features)
	if len(h.peerFeatures) > 0 {
		resp.Features = append([]string(nil), h.peerFeatures...)
	}
	h.pendingAccept = resp
	if h.holdResponse {
		return req.ClientID, sessionID, nil
	}
	if err := h.SendAccept(nil); err != nil {
		return "", "", err
	}
	return req.ClientID, sessionID, nil
}

// SendAccept writes the pending success handshake (optional depot listing).
func (h *Handshaker) SendAccept(listing []DepotEntry) error {
	if h.pendingAccept == nil {
		return fmt.Errorf("no pending handshake")
	}
	h.pendingAccept.Listing = listing
	if err := h.sendMessage(MsgHandshakeResponse, h.pendingAccept); err != nil {
		return fmt.Errorf("failed to send handshake response: %w", err)
	}
	h.pendingAccept = nil
	h.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	return nil
}

// SendReject writes a failed handshake response.
func (h *Handshaker) SendReject(reason string) error {
	resp := &HandshakeResponse{
		ProtocolVersion: ProtocolVersion,
		Accepted:        false,
		Reason:          reason,
	}
	h.pendingAccept = nil
	return h.sendMessage(MsgHandshakeResponse, resp)
}

// sendMessage encodes and sends a protocol message
func (h *Handshaker) sendMessage(msgType MessageType, payload interface{}) error {
	msg := &Message{
		Type:    msgType,
		Payload: payload,
	}

	data, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("failed to marshal message: %w", err)
	}

	return h.conn.WriteMessage(data)
}

// receiveMessage reads and decodes a protocol message.
// SECURITY: Uses MaxControlMessageSize for handshake messages (M1).
func (h *Handshaker) receiveMessage() (*Message, error) {
	data, err := h.conn.ReadMessageWithLimit(transport.MaxControlMessageSize)
	if err != nil {
		return nil, fmt.Errorf("failed to read message: %w", err)
	}
	return decodeControlMessage(data)
}

func decodeControlMessage(data []byte) (*Message, error) {
	var raw struct {
		Type    MessageType     `json:"type"`
		Payload json.RawMessage `json:"payload"`
	}

	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("failed to unmarshal message: %w", err)
	}

	msg := &Message{Type: raw.Type}

	// Unmarshal payload based on message type
	switch raw.Type {
	case MsgHandshakeRequest:
		var req HandshakeRequest
		if err := json.Unmarshal(raw.Payload, &req); err != nil {
			return nil, fmt.Errorf("failed to unmarshal handshake request: %w", err)
		}
		msg.Payload = &req

	case MsgHandshakeResponse:
		var resp HandshakeResponse
		if err := json.Unmarshal(raw.Payload, &resp); err != nil {
			return nil, fmt.Errorf("failed to unmarshal handshake response: %w", err)
		}
		msg.Payload = &resp

	default:
		return nil, fmt.Errorf("unexpected message type during handshake: %d", raw.Type)
	}

	return msg, nil
}
