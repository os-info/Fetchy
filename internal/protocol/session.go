package protocol

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/os-info/Fetchy/internal/transport"
)

// Session represents an established transfer session
type Session struct {
	ID        string
	ClientID  string
	CreatedAt time.Time
	conn      transport.Framer
}

// NewSession creates a new Session with the given parameters
func NewSession(id, clientID string, conn transport.Framer) *Session {
	return &Session{
		ID:        id,
		ClientID:  clientID,
		CreatedAt: time.Now(),
		conn:      conn,
	}
}

// SendMessage sends a protocol message over the session connection
func (s *Session) SendMessage(msg *Message) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("failed to marshal message: %w", err)
	}

	if err := s.conn.WriteMessage(data); err != nil {
		return fmt.Errorf("failed to send message: %w", err)
	}

	return nil
}

// ReceiveMessage receives a control protocol message (limited to 1MB).
// SECURITY: Uses MaxControlMessageSize for all non-chunk messages (H4 — HIGH).
func (s *Session) ReceiveMessage() (*Message, error) {
	return s.receiveWithLimit(transport.MaxControlMessageSize)
}

// ReceiveDataMessage receives a data message (limited to 128MB).
// Unused by the v2 data plane (binary frames use ReadMessageWithLimit);
// left for control-path tests and leftover JSON codec helpers.
func (s *Session) ReceiveDataMessage() (*Message, error) {
	return s.receiveWithLimit(transport.MaxDataMessageSize)
}

// receiveWithLimit reads and decodes a protocol message with the given size limit.
func (s *Session) receiveWithLimit(maxSize uint32) (*Message, error) {
	data, err := s.conn.ReadMessageWithLimit(maxSize)
	if err != nil {
		return nil, fmt.Errorf("failed to read message: %w", err)
	}

	// First unmarshal to get the message type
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
		var payload HandshakeRequest
		if err := json.Unmarshal(raw.Payload, &payload); err != nil {
			return nil, fmt.Errorf("failed to unmarshal payload: %w", err)
		}
		msg.Payload = &payload

	case MsgHandshakeResponse:
		var payload HandshakeResponse
		if err := json.Unmarshal(raw.Payload, &payload); err != nil {
			return nil, fmt.Errorf("failed to unmarshal payload: %w", err)
		}
		msg.Payload = &payload

	case MsgManifest:
		// Keep as raw JSON for now - manifest type should be defined elsewhere
		msg.Payload = raw.Payload

	case MsgResumeState:
		var payload ResumeState
		if err := json.Unmarshal(raw.Payload, &payload); err != nil {
			return nil, fmt.Errorf("failed to unmarshal payload: %w", err)
		}
		msg.Payload = &payload

	case MsgChunkRequest:
		var payload ChunkRequest
		if err := json.Unmarshal(raw.Payload, &payload); err != nil {
			return nil, fmt.Errorf("failed to unmarshal payload: %w", err)
		}
		msg.Payload = &payload

	case MsgChunkData:
		var payload ChunkData
		if err := json.Unmarshal(raw.Payload, &payload); err != nil {
			return nil, fmt.Errorf("failed to unmarshal payload: %w", err)
		}
		msg.Payload = &payload

	case MsgChunkAck:
		var payload ChunkAck
		if err := json.Unmarshal(raw.Payload, &payload); err != nil {
			return nil, fmt.Errorf("failed to unmarshal payload: %w", err)
		}
		msg.Payload = &payload

	case MsgError:
		var payload ErrorMessage
		if err := json.Unmarshal(raw.Payload, &payload); err != nil {
			return nil, fmt.Errorf("failed to unmarshal payload: %w", err)
		}
		msg.Payload = &payload

	case MsgTransferComplete:
		var payload TransferComplete
		if err := json.Unmarshal(raw.Payload, &payload); err != nil {
			return nil, fmt.Errorf("failed to unmarshal payload: %w", err)
		}
		msg.Payload = &payload

	default:
		return nil, fmt.Errorf("unknown message type: %d", raw.Type)
	}

	return msg, nil
}

// Close closes the session and its underlying connection
func (s *Session) Close() error {
	if s.conn == nil {
		return nil
	}
	return s.conn.Close()
}

// Conn returns the underlying framed transport connection
func (s *Session) Conn() transport.Framer {
	return s.conn
}
