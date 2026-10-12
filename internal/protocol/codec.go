package protocol

import (
	"encoding/json"
	"fmt"
)

// Wire format:
// [1 byte message type][JSON payload]

// Encode serializes a message for transmission
func Encode(msg *Message) ([]byte, error) {
	if msg == nil {
		return nil, fmt.Errorf("cannot encode nil message")
	}

	payload, err := json.Marshal(msg.Payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal payload: %w", err)
	}

	// Allocate buffer: 1 byte for type + payload
	result := make([]byte, 1+len(payload))
	result[0] = byte(msg.Type)
	copy(result[1:], payload)

	return result, nil
}

// Decode deserializes a message from bytes
func Decode(data []byte) (*Message, error) {
	if len(data) < 1 {
		return nil, fmt.Errorf("message too short: need at least 1 byte")
	}

	msgType := MessageType(data[0])
	payload := data[1:]

	msg := &Message{
		Type: msgType,
	}

	// Decode payload based on message type
	var err error
	switch msgType {
	case MsgHandshakeRequest:
		var req HandshakeRequest
		err = json.Unmarshal(payload, &req)
		msg.Payload = &req
	case MsgHandshakeResponse:
		var resp HandshakeResponse
		err = json.Unmarshal(payload, &resp)
		msg.Payload = &resp
	case MsgManifest:
		// Manifest payload is handled externally (from manifest package)
		// Store as raw JSON for now
		var raw json.RawMessage
		err = json.Unmarshal(payload, &raw)
		msg.Payload = raw
	case MsgResumeState:
		var state ResumeState
		err = json.Unmarshal(payload, &state)
		msg.Payload = &state
	case MsgChunkRequest:
		var req ChunkRequest
		err = json.Unmarshal(payload, &req)
		msg.Payload = &req
	case MsgChunkData:
		var chunk ChunkData
		err = json.Unmarshal(payload, &chunk)
		msg.Payload = &chunk
	case MsgChunkAck:
		var ack ChunkAck
		err = json.Unmarshal(payload, &ack)
		msg.Payload = &ack
	case MsgError:
		var errMsg ErrorMessage
		err = json.Unmarshal(payload, &errMsg)
		msg.Payload = &errMsg
	case MsgTransferComplete:
		var complete TransferComplete
		err = json.Unmarshal(payload, &complete)
		msg.Payload = &complete
	default:
		return nil, fmt.Errorf("unknown message type: %d", msgType)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal payload for type %d: %w", msgType, err)
	}

	return msg, nil
}

// EncodeHandshakeRequest encodes a HandshakeRequest message
func EncodeHandshakeRequest(req *HandshakeRequest) ([]byte, error) {
	return Encode(&Message{Type: MsgHandshakeRequest, Payload: req})
}

// DecodeHandshakeRequest decodes a HandshakeRequest from bytes
func DecodeHandshakeRequest(data []byte) (*HandshakeRequest, error) {
	msg, err := Decode(data)
	if err != nil {
		return nil, err
	}
	if msg.Type != MsgHandshakeRequest {
		return nil, fmt.Errorf("expected HandshakeRequest, got type %d", msg.Type)
	}
	req, ok := msg.Payload.(*HandshakeRequest)
	if !ok {
		return nil, fmt.Errorf("invalid payload type for HandshakeRequest")
	}
	return req, nil
}

// EncodeHandshakeResponse encodes a HandshakeResponse message
func EncodeHandshakeResponse(resp *HandshakeResponse) ([]byte, error) {
	return Encode(&Message{Type: MsgHandshakeResponse, Payload: resp})
}

// DecodeHandshakeResponse decodes a HandshakeResponse from bytes
func DecodeHandshakeResponse(data []byte) (*HandshakeResponse, error) {
	msg, err := Decode(data)
	if err != nil {
		return nil, err
	}
	if msg.Type != MsgHandshakeResponse {
		return nil, fmt.Errorf("expected HandshakeResponse, got type %d", msg.Type)
	}
	resp, ok := msg.Payload.(*HandshakeResponse)
	if !ok {
		return nil, fmt.Errorf("invalid payload type for HandshakeResponse")
	}
	return resp, nil
}

// EncodeResumeState encodes a ResumeState message
func EncodeResumeState(state *ResumeState) ([]byte, error) {
	return Encode(&Message{Type: MsgResumeState, Payload: state})
}

// DecodeResumeState decodes a ResumeState from bytes
func DecodeResumeState(data []byte) (*ResumeState, error) {
	msg, err := Decode(data)
	if err != nil {
		return nil, err
	}
	if msg.Type != MsgResumeState {
		return nil, fmt.Errorf("expected ResumeState, got type %d", msg.Type)
	}
	state, ok := msg.Payload.(*ResumeState)
	if !ok {
		return nil, fmt.Errorf("invalid payload type for ResumeState")
	}
	return state, nil
}

// EncodeChunkRequest encodes a ChunkRequest message
func EncodeChunkRequest(req *ChunkRequest) ([]byte, error) {
	return Encode(&Message{Type: MsgChunkRequest, Payload: req})
}

// DecodeChunkRequest decodes a ChunkRequest from bytes
func DecodeChunkRequest(data []byte) (*ChunkRequest, error) {
	msg, err := Decode(data)
	if err != nil {
		return nil, err
	}
	if msg.Type != MsgChunkRequest {
		return nil, fmt.Errorf("expected ChunkRequest, got type %d", msg.Type)
	}
	req, ok := msg.Payload.(*ChunkRequest)
	if !ok {
		return nil, fmt.Errorf("invalid payload type for ChunkRequest")
	}
	return req, nil
}

// EncodeChunkData encodes a ChunkData message
func EncodeChunkData(chunk *ChunkData) ([]byte, error) {
	return Encode(&Message{Type: MsgChunkData, Payload: chunk})
}

// DecodeChunkData decodes a ChunkData from bytes
func DecodeChunkData(data []byte) (*ChunkData, error) {
	msg, err := Decode(data)
	if err != nil {
		return nil, err
	}
	if msg.Type != MsgChunkData {
		return nil, fmt.Errorf("expected ChunkData, got type %d", msg.Type)
	}
	chunk, ok := msg.Payload.(*ChunkData)
	if !ok {
		return nil, fmt.Errorf("invalid payload type for ChunkData")
	}
	return chunk, nil
}

// EncodeChunkAck encodes a ChunkAck message
func EncodeChunkAck(ack *ChunkAck) ([]byte, error) {
	return Encode(&Message{Type: MsgChunkAck, Payload: ack})
}

// DecodeChunkAck decodes a ChunkAck from bytes
func DecodeChunkAck(data []byte) (*ChunkAck, error) {
	msg, err := Decode(data)
	if err != nil {
		return nil, err
	}
	if msg.Type != MsgChunkAck {
		return nil, fmt.Errorf("expected ChunkAck, got type %d", msg.Type)
	}
	ack, ok := msg.Payload.(*ChunkAck)
	if !ok {
		return nil, fmt.Errorf("invalid payload type for ChunkAck")
	}
	return ack, nil
}

// EncodeErrorMessage encodes an ErrorMessage
func EncodeErrorMessage(errMsg *ErrorMessage) ([]byte, error) {
	return Encode(&Message{Type: MsgError, Payload: errMsg})
}

// DecodeErrorMessage decodes an ErrorMessage from bytes
func DecodeErrorMessage(data []byte) (*ErrorMessage, error) {
	msg, err := Decode(data)
	if err != nil {
		return nil, err
	}
	if msg.Type != MsgError {
		return nil, fmt.Errorf("expected ErrorMessage, got type %d", msg.Type)
	}
	errMsg, ok := msg.Payload.(*ErrorMessage)
	if !ok {
		return nil, fmt.Errorf("invalid payload type for ErrorMessage")
	}
	return errMsg, nil
}

// EncodeTransferComplete encodes a TransferComplete message
func EncodeTransferComplete(complete *TransferComplete) ([]byte, error) {
	return Encode(&Message{Type: MsgTransferComplete, Payload: complete})
}

// DecodeTransferComplete decodes a TransferComplete from bytes
func DecodeTransferComplete(data []byte) (*TransferComplete, error) {
	msg, err := Decode(data)
	if err != nil {
		return nil, err
	}
	if msg.Type != MsgTransferComplete {
		return nil, fmt.Errorf("expected TransferComplete, got type %d", msg.Type)
	}
	complete, ok := msg.Payload.(*TransferComplete)
	if !ok {
		return nil, fmt.Errorf("invalid payload type for TransferComplete")
	}
	return complete, nil
}
