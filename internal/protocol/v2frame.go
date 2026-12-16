package protocol

import (
	"encoding/binary"
	"fmt"
)

// FrameType identifies a v2 binary data-plane frame.
type FrameType uint8

const (
	FrameJoin     FrameType = 1
	FrameBitfield FrameType = 2
	FrameHave     FrameType = 3
	FrameCredit   FrameType = 4
	FramePiece    FrameType = 5
	FrameRequest  FrameType = 6
	FrameCancel   FrameType = 7
	FrameReject   FrameType = 8
	FrameHash     FrameType = 9
	FrameComplete FrameType = 10
	FrameDigest   FrameType = 11
	// FramePieceLZ4 and FrameZero are sent only after the handshake
	// negotiated them (see DataFeatures); a peer that did not ask for them
	// never receives them.
	FramePieceLZ4 FrameType = 12
	FrameZero     FrameType = 13
	// FrameFinalVerify is the receiver's answer to complete when the
	// final-verify feature was negotiated (JSON FinalVerify payload).
	FrameFinalVerify FrameType = 14
)

// MaxV2Payload is the hard cap on a v2 frame payload including the type byte.
const MaxV2Payload = 1 << 20 // 1 MiB

// Frame is a decoded v2 inner frame (type + payload, or keepalive).
type Frame struct {
	Type    FrameType
	Payload []byte
}

// EncodeFrame serializes a frame to an inner payload (no length prefix).
// Keepalive (Type 0, empty payload) yields a nil/empty slice.
func EncodeFrame(f Frame) ([]byte, error) {
	if f.Type == 0 && len(f.Payload) == 0 {
		return nil, nil
	}
	if 1+len(f.Payload) > MaxV2Payload {
		return nil, fmt.Errorf("v2 frame payload too large: %d bytes (max %d including type)", 1+len(f.Payload), MaxV2Payload)
	}
	out := make([]byte, 1+len(f.Payload))
	out[0] = byte(f.Type)
	copy(out[1:], f.Payload)
	return out, nil
}

// DecodeFrame parses an inner payload into a Frame.
// Empty data is keepalive (Type 0, Payload nil).
func DecodeFrame(data []byte) (Frame, error) {
	if len(data) == 0 {
		return Frame{}, nil
	}
	return Frame{
		Type:    FrameType(data[0]),
		Payload: data[1:],
	}, nil
}

// EncodeJoin encodes sessionID (16 bytes) + role (1 byte). Role 1 = sender.
func EncodeJoin(sessionID [16]byte, role uint8) []byte {
	out := make([]byte, 17)
	copy(out[:16], sessionID[:])
	out[16] = role
	return out
}

// DecodeJoin parses a join payload.
func DecodeJoin(p []byte) (sessionID [16]byte, role uint8, err error) {
	if len(p) != 17 {
		return sessionID, 0, fmt.Errorf("join payload: want 17 bytes, got %d", len(p))
	}
	copy(sessionID[:], p[:16])
	return sessionID, p[16], nil
}

// EncodeHave encodes a piece index.
func EncodeHave(piece uint32) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, piece)
	return out
}

// DecodeHave parses a have payload.
func DecodeHave(p []byte) (piece uint32, err error) {
	if len(p) != 4 {
		return 0, fmt.Errorf("have payload: want 4 bytes, got %d", len(p))
	}
	return binary.BigEndian.Uint32(p), nil
}

// EncodeCredit encodes a credit grant.
func EncodeCredit(n uint32) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, n)
	return out
}

// DecodeCredit parses a credit payload.
func DecodeCredit(p []byte) (n uint32, err error) {
	if len(p) != 4 {
		return 0, fmt.Errorf("credit payload: want 4 bytes, got %d", len(p))
	}
	return binary.BigEndian.Uint32(p), nil
}

// EncodePiece encodes piece | offset | length | data (all multi-byte big-endian).
func EncodePiece(piece, offset, length uint32, data []byte) []byte {
	out := make([]byte, 12+len(data))
	binary.BigEndian.PutUint32(out[0:4], piece)
	binary.BigEndian.PutUint32(out[4:8], offset)
	binary.BigEndian.PutUint32(out[8:12], length)
	copy(out[12:], data)
	return out
}

// DecodePiece parses a piece payload. length field must match trailing data size.
func DecodePiece(p []byte) (piece, offset, length uint32, data []byte, err error) {
	if len(p) < 12 {
		return 0, 0, 0, nil, fmt.Errorf("piece payload: want at least 12 bytes, got %d", len(p))
	}
	piece = binary.BigEndian.Uint32(p[0:4])
	offset = binary.BigEndian.Uint32(p[4:8])
	length = binary.BigEndian.Uint32(p[8:12])
	if len(p) != 12+int(length) {
		return 0, 0, 0, nil, fmt.Errorf("piece payload: length field %d but have %d data bytes", length, len(p)-12)
	}
	return piece, offset, length, p[12:], nil
}

// EncodeRequest encodes piece | offset | length (also used for cancel).
func EncodeRequest(piece, offset, length uint32) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint32(out[0:4], piece)
	binary.BigEndian.PutUint32(out[4:8], offset)
	binary.BigEndian.PutUint32(out[8:12], length)
	return out
}

// DecodeRequest parses a request/cancel payload.
func DecodeRequest(p []byte) (piece, offset, length uint32, err error) {
	if len(p) != 12 {
		return 0, 0, 0, fmt.Errorf("request payload: want 12 bytes, got %d", len(p))
	}
	piece = binary.BigEndian.Uint32(p[0:4])
	offset = binary.BigEndian.Uint32(p[4:8])
	length = binary.BigEndian.Uint32(p[8:12])
	return piece, offset, length, nil
}

// EncodeReject encodes piece | offset | code.
func EncodeReject(piece, offset uint32, code uint8) []byte {
	out := make([]byte, 9)
	binary.BigEndian.PutUint32(out[0:4], piece)
	binary.BigEndian.PutUint32(out[4:8], offset)
	out[8] = code
	return out
}

// DecodeReject parses a reject payload.
func DecodeReject(p []byte) (piece, offset uint32, code uint8, err error) {
	if len(p) != 9 {
		return 0, 0, 0, fmt.Errorf("reject payload: want 9 bytes, got %d", len(p))
	}
	piece = binary.BigEndian.Uint32(p[0:4])
	offset = binary.BigEndian.Uint32(p[4:8])
	return piece, offset, p[8], nil
}

// EncodeHash encodes piece index + 32-byte hash.
func EncodeHash(piece uint32, sum [32]byte) []byte {
	out := make([]byte, 36)
	binary.BigEndian.PutUint32(out[0:4], piece)
	copy(out[4:], sum[:])
	return out
}

// DecodeHash parses a hash payload.
func DecodeHash(p []byte) (piece uint32, sum [32]byte, err error) {
	if len(p) != 36 {
		return 0, sum, fmt.Errorf("hash payload: want 36 bytes, got %d", len(p))
	}
	piece = binary.BigEndian.Uint32(p[0:4])
	copy(sum[:], p[4:36])
	return piece, sum, nil
}

// EncodeComplete encodes a completion status byte.
func EncodeComplete(ok uint8) []byte {
	return []byte{ok}
}

// DecodeComplete parses a complete payload.
func DecodeComplete(p []byte) (ok uint8, err error) {
	if len(p) != 1 {
		return 0, fmt.Errorf("complete payload: want 1 byte, got %d", len(p))
	}
	return p[0], nil
}

// EncodePieceLZ4 encodes piece | offset | raw length | LZ4 block. rawLen is
// the length of the block before compression; the compressed bytes take
// the rest of the payload.
func EncodePieceLZ4(piece, offset, rawLen uint32, compressed []byte) []byte {
	out := make([]byte, 12+len(compressed))
	binary.BigEndian.PutUint32(out[0:4], piece)
	binary.BigEndian.PutUint32(out[4:8], offset)
	binary.BigEndian.PutUint32(out[8:12], rawLen)
	copy(out[12:], compressed)
	return out
}

// DecodePieceLZ4 parses a compressed piece payload. It checks only the
// framing; the caller bounds rawLen and decompresses.
func DecodePieceLZ4(p []byte) (piece, offset, rawLen uint32, compressed []byte, err error) {
	if len(p) < 13 {
		return 0, 0, 0, nil, fmt.Errorf("lz4 piece payload: want at least 13 bytes, got %d", len(p))
	}
	piece = binary.BigEndian.Uint32(p[0:4])
	offset = binary.BigEndian.Uint32(p[4:8])
	rawLen = binary.BigEndian.Uint32(p[8:12])
	return piece, offset, rawLen, p[12:], nil
}

// EncodeZero encodes piece | offset | length for a block of zero bytes.
func EncodeZero(piece, offset, length uint32) []byte {
	return EncodeRequest(piece, offset, length)
}

// DecodeZero parses a zero-block payload.
func DecodeZero(p []byte) (piece, offset, length uint32, err error) {
	if len(p) != 12 {
		return 0, 0, 0, fmt.Errorf("zero payload: want 12 bytes, got %d", len(p))
	}
	return DecodeRequest(p)
}
