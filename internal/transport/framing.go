package transport

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	// MaxMessageSize is the maximum allowed message size (128MB).
	// Used for backward compatibility and chunk data messages.
	MaxMessageSize = 128 * 1024 * 1024

	// SECURITY: Differentiated max message sizes by type (M1 — MEDIUM).
	// MaxControlMessageSize is the limit for handshake, acks, manifests.
	MaxControlMessageSize = 1 * 1024 * 1024 // 1 MB
	// MaxDataMessageSize is the limit for chunk data messages.
	MaxDataMessageSize = 128 * 1024 * 1024 // 128 MB

	// MaxV2FrameSize is the hard cap for a v2 binary data-plane frame
	// (matches protocol.MaxV2Payload, 1 MiB including the type byte).
	MaxV2FrameSize = 1 << 20

	// LengthPrefixSize is the size of the length prefix in bytes.
	LengthPrefixSize = 4
)

// ErrMessageTooLarge is returned when a message exceeds MaxMessageSize.
var ErrMessageTooLarge = fmt.Errorf("message exceeds maximum size of %d bytes", MaxMessageSize)

// WriteMessage writes a length-prefixed message to the connection.
// Format: [4-byte big-endian length][payload]
// SECURITY: Serialized with mutex to prevent interleaved writes (M5 — MEDIUM).
func (c *Conn) WriteMessage(data []byte) error {
	if len(data) > MaxMessageSize {
		return ErrMessageTooLarge
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	// Write length prefix (4 bytes, big-endian)
	lengthBuf := make([]byte, LengthPrefixSize)
	binary.BigEndian.PutUint32(lengthBuf, uint32(len(data)))

	if _, err := c.conn.Write(lengthBuf); err != nil {
		return fmt.Errorf("failed to write message length: %w", err)
	}

	// Write payload
	if len(data) > 0 {
		if _, err := c.conn.Write(data); err != nil {
			return fmt.Errorf("failed to write message payload: %w", err)
		}
	}

	return nil
}

// ReadMessage reads a length-prefixed message from the connection.
// Returns the message payload without the length prefix.
// Uses MaxV2FrameSize as the default limit (M-4).
func (c *Conn) ReadMessage() ([]byte, error) {
	return c.ReadMessageWithLimit(MaxV2FrameSize)
}

// ReadMessageWithLimit reads a length-prefixed message with a custom size limit.
// SECURITY: Use MaxControlMessageSize for control messages (M1 — MEDIUM).
func (c *Conn) ReadMessageWithLimit(maxSize uint32) ([]byte, error) {
	// Read length prefix
	lengthBuf := make([]byte, LengthPrefixSize)
	if _, err := io.ReadFull(c.conn, lengthBuf); err != nil {
		if err == io.EOF {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("failed to read message length: %w", err)
	}

	length := binary.BigEndian.Uint32(lengthBuf)

	// Validate message size
	if length > maxSize {
		return nil, fmt.Errorf("message size %d exceeds limit of %d bytes", length, maxSize)
	}

	// Handle empty messages
	if length == 0 {
		return []byte{}, nil
	}

	// Read payload
	payload := make([]byte, length)
	if _, err := io.ReadFull(c.conn, payload); err != nil {
		return nil, fmt.Errorf("failed to read message payload: %w", err)
	}

	return payload, nil
}

// WriteRaw writes raw bytes to the connection without framing.
// Use this for streaming large data where framing overhead is undesirable.
// SECURITY: Serialized with mutex to prevent interleaved writes (M5 — MEDIUM).
func (c *Conn) WriteRaw(data []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.conn.Write(data)
}

// ReadRaw reads raw bytes from the connection without framing.
func (c *Conn) ReadRaw(buf []byte) (int, error) {
	return c.conn.Read(buf)
}

// Read implements io.Reader interface.
func (c *Conn) Read(buf []byte) (int, error) {
	return c.conn.Read(buf)
}

// Write implements io.Writer interface.
// SECURITY: Serialized with mutex to prevent interleaved writes (M5 — MEDIUM).
func (c *Conn) Write(data []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.conn.Write(data)
}
