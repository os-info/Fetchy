package protocol

import (
	"testing"
)

func TestEncodeDecodeHandshakeRequest(t *testing.T) {
	original := &HandshakeRequest{
		ProtocolVersion: 2,
		ClientID:        "test-client-123",
		PieceSize:       4 << 20,
		BlockSize:       256 << 10,
		MaxConnections:  4,
	}

	encoded, err := EncodeHandshakeRequest(original)
	if err != nil {
		t.Fatalf("failed to encode: %v", err)
	}

	// Verify message type byte
	if MessageType(encoded[0]) != MsgHandshakeRequest {
		t.Errorf("wrong message type: got %d, want %d", encoded[0], MsgHandshakeRequest)
	}

	decoded, err := DecodeHandshakeRequest(encoded)
	if err != nil {
		t.Fatalf("failed to decode: %v", err)
	}

	if decoded.ProtocolVersion != original.ProtocolVersion {
		t.Errorf("ProtocolVersion mismatch: got %d, want %d", decoded.ProtocolVersion, original.ProtocolVersion)
	}
	if decoded.ClientID != original.ClientID {
		t.Errorf("ClientID mismatch: got %s, want %s", decoded.ClientID, original.ClientID)
	}
	if decoded.PieceSize != original.PieceSize {
		t.Errorf("PieceSize mismatch: got %d, want %d", decoded.PieceSize, original.PieceSize)
	}
	if decoded.BlockSize != original.BlockSize {
		t.Errorf("BlockSize mismatch: got %d, want %d", decoded.BlockSize, original.BlockSize)
	}
	if decoded.MaxConnections != original.MaxConnections {
		t.Errorf("MaxConnections mismatch: got %d, want %d", decoded.MaxConnections, original.MaxConnections)
	}
}

func TestEncodeDecodeHandshakeResponse(t *testing.T) {
	tests := []struct {
		name     string
		response *HandshakeResponse
	}{
		{
			name: "accepted",
			response: &HandshakeResponse{
				ProtocolVersion: 2,
				Accepted:        true,
				SessionID:       "session-456",
				PieceSize:       4 << 20,
				BlockSize:       256 << 10,
				MaxConnections:  4,
			},
		},
		{
			name: "rejected",
			response: &HandshakeResponse{
				ProtocolVersion: 2,
				Accepted:        false,
				Reason:          "version mismatch",
				SessionID:       "",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encoded, err := EncodeHandshakeResponse(tt.response)
			if err != nil {
				t.Fatalf("failed to encode: %v", err)
			}

			decoded, err := DecodeHandshakeResponse(encoded)
			if err != nil {
				t.Fatalf("failed to decode: %v", err)
			}

			if decoded.ProtocolVersion != tt.response.ProtocolVersion {
				t.Errorf("ProtocolVersion mismatch: got %d, want %d", decoded.ProtocolVersion, tt.response.ProtocolVersion)
			}
			if decoded.Accepted != tt.response.Accepted {
				t.Errorf("Accepted mismatch: got %v, want %v", decoded.Accepted, tt.response.Accepted)
			}
			if decoded.Reason != tt.response.Reason {
				t.Errorf("Reason mismatch: got %s, want %s", decoded.Reason, tt.response.Reason)
			}
			if decoded.SessionID != tt.response.SessionID {
				t.Errorf("SessionID mismatch: got %s, want %s", decoded.SessionID, tt.response.SessionID)
			}
			if decoded.PieceSize != tt.response.PieceSize {
				t.Errorf("PieceSize mismatch: got %d, want %d", decoded.PieceSize, tt.response.PieceSize)
			}
			if decoded.BlockSize != tt.response.BlockSize {
				t.Errorf("BlockSize mismatch: got %d, want %d", decoded.BlockSize, tt.response.BlockSize)
			}
			if decoded.MaxConnections != tt.response.MaxConnections {
				t.Errorf("MaxConnections mismatch: got %d, want %d", decoded.MaxConnections, tt.response.MaxConnections)
			}
		})
	}
}

func TestEncodeDecodeResumeState(t *testing.T) {
	original := &ResumeState{
		ManifestID: "manifest-789",
		ReceivedChunks: []ChunkID{
			{FileIndex: 0, ChunkIndex: 0},
			{FileIndex: 0, ChunkIndex: 1},
			{FileIndex: 1, ChunkIndex: 0},
		},
	}

	encoded, err := EncodeResumeState(original)
	if err != nil {
		t.Fatalf("failed to encode: %v", err)
	}

	decoded, err := DecodeResumeState(encoded)
	if err != nil {
		t.Fatalf("failed to decode: %v", err)
	}

	if decoded.ManifestID != original.ManifestID {
		t.Errorf("ManifestID mismatch: got %s, want %s", decoded.ManifestID, original.ManifestID)
	}
	if len(decoded.ReceivedChunks) != len(original.ReceivedChunks) {
		t.Fatalf("ReceivedChunks length mismatch: got %d, want %d", len(decoded.ReceivedChunks), len(original.ReceivedChunks))
	}
	for i, chunk := range decoded.ReceivedChunks {
		if chunk != original.ReceivedChunks[i] {
			t.Errorf("ReceivedChunks[%d] mismatch: got %v, want %v", i, chunk, original.ReceivedChunks[i])
		}
	}
}

func TestEncodeDecodeChunkRequest(t *testing.T) {
	original := &ChunkRequest{
		FileIndex:  2,
		ChunkIndex: 15,
	}

	encoded, err := EncodeChunkRequest(original)
	if err != nil {
		t.Fatalf("failed to encode: %v", err)
	}

	decoded, err := DecodeChunkRequest(encoded)
	if err != nil {
		t.Fatalf("failed to decode: %v", err)
	}

	if decoded.FileIndex != original.FileIndex {
		t.Errorf("FileIndex mismatch: got %d, want %d", decoded.FileIndex, original.FileIndex)
	}
	if decoded.ChunkIndex != original.ChunkIndex {
		t.Errorf("ChunkIndex mismatch: got %d, want %d", decoded.ChunkIndex, original.ChunkIndex)
	}
}

func TestEncodeDecodeChunkData(t *testing.T) {
	original := &ChunkData{
		FileIndex:  1,
		ChunkIndex: 5,
		Data:       []byte("test chunk data with some content"),
		Hash:       "sha256:abc123def456",
	}

	encoded, err := EncodeChunkData(original)
	if err != nil {
		t.Fatalf("failed to encode: %v", err)
	}

	decoded, err := DecodeChunkData(encoded)
	if err != nil {
		t.Fatalf("failed to decode: %v", err)
	}

	if decoded.FileIndex != original.FileIndex {
		t.Errorf("FileIndex mismatch: got %d, want %d", decoded.FileIndex, original.FileIndex)
	}
	if decoded.ChunkIndex != original.ChunkIndex {
		t.Errorf("ChunkIndex mismatch: got %d, want %d", decoded.ChunkIndex, original.ChunkIndex)
	}
	if string(decoded.Data) != string(original.Data) {
		t.Errorf("Data mismatch: got %s, want %s", decoded.Data, original.Data)
	}
	if decoded.Hash != original.Hash {
		t.Errorf("Hash mismatch: got %s, want %s", decoded.Hash, original.Hash)
	}
}

func TestEncodeDecodeChunkAck(t *testing.T) {
	tests := []struct {
		name string
		ack  *ChunkAck
	}{
		{
			name: "success",
			ack: &ChunkAck{
				FileIndex:  0,
				ChunkIndex: 10,
				Success:    true,
			},
		},
		{
			name: "failure",
			ack: &ChunkAck{
				FileIndex:  1,
				ChunkIndex: 5,
				Success:    false,
				Error:      "hash mismatch",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encoded, err := EncodeChunkAck(tt.ack)
			if err != nil {
				t.Fatalf("failed to encode: %v", err)
			}

			decoded, err := DecodeChunkAck(encoded)
			if err != nil {
				t.Fatalf("failed to decode: %v", err)
			}

			if decoded.FileIndex != tt.ack.FileIndex {
				t.Errorf("FileIndex mismatch: got %d, want %d", decoded.FileIndex, tt.ack.FileIndex)
			}
			if decoded.ChunkIndex != tt.ack.ChunkIndex {
				t.Errorf("ChunkIndex mismatch: got %d, want %d", decoded.ChunkIndex, tt.ack.ChunkIndex)
			}
			if decoded.Success != tt.ack.Success {
				t.Errorf("Success mismatch: got %v, want %v", decoded.Success, tt.ack.Success)
			}
			if decoded.Error != tt.ack.Error {
				t.Errorf("Error mismatch: got %s, want %s", decoded.Error, tt.ack.Error)
			}
		})
	}
}

func TestEncodeDecodeErrorMessage(t *testing.T) {
	tests := []struct {
		name   string
		errMsg *ErrorMessage
	}{
		{
			name: "fatal error",
			errMsg: &ErrorMessage{
				Code:    ErrCodeVersionMismatch,
				Message: "protocol version not supported",
				Fatal:   true,
			},
		},
		{
			name: "non-fatal error",
			errMsg: &ErrorMessage{
				Code:    ErrCodeChunkHashMismatch,
				Message: "chunk hash verification failed",
				Fatal:   false,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encoded, err := EncodeErrorMessage(tt.errMsg)
			if err != nil {
				t.Fatalf("failed to encode: %v", err)
			}

			decoded, err := DecodeErrorMessage(encoded)
			if err != nil {
				t.Fatalf("failed to decode: %v", err)
			}

			if decoded.Code != tt.errMsg.Code {
				t.Errorf("Code mismatch: got %d, want %d", decoded.Code, tt.errMsg.Code)
			}
			if decoded.Message != tt.errMsg.Message {
				t.Errorf("Message mismatch: got %s, want %s", decoded.Message, tt.errMsg.Message)
			}
			if decoded.Fatal != tt.errMsg.Fatal {
				t.Errorf("Fatal mismatch: got %v, want %v", decoded.Fatal, tt.errMsg.Fatal)
			}
		})
	}
}

func TestEncodeDecodeTransferComplete(t *testing.T) {
	original := &TransferComplete{
		Success:     true,
		TotalBytes:  1048576,
		TotalChunks: 16,
		Duration:    5000,
	}

	encoded, err := EncodeTransferComplete(original)
	if err != nil {
		t.Fatalf("failed to encode: %v", err)
	}

	decoded, err := DecodeTransferComplete(encoded)
	if err != nil {
		t.Fatalf("failed to decode: %v", err)
	}

	if decoded.Success != original.Success {
		t.Errorf("Success mismatch: got %v, want %v", decoded.Success, original.Success)
	}
	if decoded.TotalBytes != original.TotalBytes {
		t.Errorf("TotalBytes mismatch: got %d, want %d", decoded.TotalBytes, original.TotalBytes)
	}
	if decoded.TotalChunks != original.TotalChunks {
		t.Errorf("TotalChunks mismatch: got %d, want %d", decoded.TotalChunks, original.TotalChunks)
	}
	if decoded.Duration != original.Duration {
		t.Errorf("Duration mismatch: got %d, want %d", decoded.Duration, original.Duration)
	}
}

func TestDecodeEmptyData(t *testing.T) {
	_, err := Decode([]byte{})
	if err == nil {
		t.Error("expected error for empty data, got nil")
	}
}

func TestDecodeUnknownMessageType(t *testing.T) {
	data := []byte{255, '{', '}'}
	_, err := Decode(data)
	if err == nil {
		t.Error("expected error for unknown message type, got nil")
	}
}

func TestDecodeMalformedJSON(t *testing.T) {
	// Message type byte followed by invalid JSON
	data := []byte{byte(MsgHandshakeRequest), '{', 'n', 'o', 't', ' ', 'j', 's', 'o', 'n'}
	_, err := Decode(data)
	if err == nil {
		t.Error("expected error for malformed JSON, got nil")
	}
}

func TestDecodeWrongMessageType(t *testing.T) {
	// Encode a HandshakeRequest
	req := &HandshakeRequest{
		ProtocolVersion: 2,
		ClientID:        "test",
	}
	encoded, err := EncodeHandshakeRequest(req)
	if err != nil {
		t.Fatalf("failed to encode: %v", err)
	}

	// Try to decode as HandshakeResponse
	_, err = DecodeHandshakeResponse(encoded)
	if err == nil {
		t.Error("expected error when decoding as wrong type, got nil")
	}
}

func TestEncodeNilMessage(t *testing.T) {
	_, err := Encode(nil)
	if err == nil {
		t.Error("expected error for nil message, got nil")
	}
}

func TestMessageTypeIdentification(t *testing.T) {
	tests := []struct {
		name     string
		encode   func() ([]byte, error)
		expected MessageType
	}{
		{
			name:     "HandshakeRequest",
			encode:   func() ([]byte, error) { return EncodeHandshakeRequest(&HandshakeRequest{}) },
			expected: MsgHandshakeRequest,
		},
		{
			name:     "HandshakeResponse",
			encode:   func() ([]byte, error) { return EncodeHandshakeResponse(&HandshakeResponse{}) },
			expected: MsgHandshakeResponse,
		},
		{
			name:     "ResumeState",
			encode:   func() ([]byte, error) { return EncodeResumeState(&ResumeState{}) },
			expected: MsgResumeState,
		},
		{
			name:     "ChunkRequest",
			encode:   func() ([]byte, error) { return EncodeChunkRequest(&ChunkRequest{}) },
			expected: MsgChunkRequest,
		},
		{
			name:     "ChunkData",
			encode:   func() ([]byte, error) { return EncodeChunkData(&ChunkData{}) },
			expected: MsgChunkData,
		},
		{
			name:     "ChunkAck",
			encode:   func() ([]byte, error) { return EncodeChunkAck(&ChunkAck{}) },
			expected: MsgChunkAck,
		},
		{
			name:     "ErrorMessage",
			encode:   func() ([]byte, error) { return EncodeErrorMessage(&ErrorMessage{}) },
			expected: MsgError,
		},
		{
			name:     "TransferComplete",
			encode:   func() ([]byte, error) { return EncodeTransferComplete(&TransferComplete{}) },
			expected: MsgTransferComplete,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encoded, err := tt.encode()
			if err != nil {
				t.Fatalf("failed to encode: %v", err)
			}

			if len(encoded) < 1 {
				t.Fatal("encoded data too short")
			}

			msgType := MessageType(encoded[0])
			if msgType != tt.expected {
				t.Errorf("message type mismatch: got %d, want %d", msgType, tt.expected)
			}
		})
	}
}

func TestProtocolError(t *testing.T) {
	err := NewProtocolError(ErrCodeVersionMismatch, "version mismatch", true)

	if err.Code != ErrCodeVersionMismatch {
		t.Errorf("Code mismatch: got %d, want %d", err.Code, ErrCodeVersionMismatch)
	}
	if err.Message != "version mismatch" {
		t.Errorf("Message mismatch: got %s, want %s", err.Message, "version mismatch")
	}
	if !err.Fatal {
		t.Error("expected Fatal to be true")
	}

	// Test Error() method
	errStr := err.Error()
	if errStr == "" {
		t.Error("Error() returned empty string")
	}
}

func TestIsProtocolError(t *testing.T) {
	protoErr := NewProtocolError(ErrCodeUnknown, "test", false)
	if !IsProtocolError(protoErr) {
		t.Error("IsProtocolError should return true for ProtocolError")
	}

	regularErr := &testError{msg: "regular error"}
	if IsProtocolError(regularErr) {
		t.Error("IsProtocolError should return false for non-ProtocolError")
	}
}

func TestGetProtocolError(t *testing.T) {
	protoErr := NewProtocolError(ErrCodeAuthFailed, "auth failed", true)

	extracted, ok := GetProtocolError(protoErr)
	if !ok {
		t.Error("GetProtocolError should return true for ProtocolError")
	}
	if extracted.Code != ErrCodeAuthFailed {
		t.Errorf("Code mismatch: got %d, want %d", extracted.Code, ErrCodeAuthFailed)
	}

	regularErr := &testError{msg: "regular error"}
	_, ok = GetProtocolError(regularErr)
	if ok {
		t.Error("GetProtocolError should return false for non-ProtocolError")
	}
}

func TestProtocolErrorString(t *testing.T) {
	fatalErr := NewProtocolError(ErrCodeInternalError, "internal error", true)
	fatalStr := fatalErr.Error()
	if fatalStr != "protocol error 8 (fatal): internal error" {
		t.Errorf("unexpected fatal error string: %s", fatalStr)
	}

	nonFatalErr := NewProtocolError(ErrCodeTimeout, "timeout", false)
	nonFatalStr := nonFatalErr.Error()
	if nonFatalStr != "protocol error 7: timeout" {
		t.Errorf("unexpected non-fatal error string: %s", nonFatalStr)
	}
}

func TestChunkDataWithBinaryData(t *testing.T) {
	// Test with binary data including null bytes
	binaryData := []byte{0x00, 0x01, 0x02, 0xFF, 0xFE, 0x00, 0x80}
	original := &ChunkData{
		FileIndex:  0,
		ChunkIndex: 0,
		Data:       binaryData,
		Hash:       "sha256:binary",
	}

	encoded, err := EncodeChunkData(original)
	if err != nil {
		t.Fatalf("failed to encode binary data: %v", err)
	}

	decoded, err := DecodeChunkData(encoded)
	if err != nil {
		t.Fatalf("failed to decode binary data: %v", err)
	}

	if len(decoded.Data) != len(original.Data) {
		t.Fatalf("data length mismatch: got %d, want %d", len(decoded.Data), len(original.Data))
	}
	for i, b := range decoded.Data {
		if b != original.Data[i] {
			t.Errorf("data mismatch at index %d: got %d, want %d", i, b, original.Data[i])
		}
	}
}

func TestResumeStateEmptyChunks(t *testing.T) {
	original := &ResumeState{
		ManifestID:     "empty-manifest",
		ReceivedChunks: []ChunkID{},
	}

	encoded, err := EncodeResumeState(original)
	if err != nil {
		t.Fatalf("failed to encode: %v", err)
	}

	decoded, err := DecodeResumeState(encoded)
	if err != nil {
		t.Fatalf("failed to decode: %v", err)
	}

	if decoded.ManifestID != original.ManifestID {
		t.Errorf("ManifestID mismatch: got %s, want %s", decoded.ManifestID, original.ManifestID)
	}
	if len(decoded.ReceivedChunks) != 0 {
		t.Errorf("expected empty ReceivedChunks, got %d items", len(decoded.ReceivedChunks))
	}
}

// testError is a simple error type for testing IsProtocolError
type testError struct {
	msg string
}

func (e *testError) Error() string {
	return e.msg
}
