package protocol

import (
	"errors"
	"fmt"
)

// ErrorCode identifies the type of protocol error
type ErrorCode uint16

const (
	ErrCodeUnknown           ErrorCode = 0
	ErrCodeVersionMismatch   ErrorCode = 1
	ErrCodeAuthFailed        ErrorCode = 2
	ErrCodeManifestInvalid   ErrorCode = 3
	ErrCodeChunkHashMismatch ErrorCode = 4
	ErrCodeStorageFull       ErrorCode = 5
	ErrCodeTransferAborted   ErrorCode = 6
	ErrCodeTimeout           ErrorCode = 7
	ErrCodeInternalError     ErrorCode = 8
)

// ErrorMessage is sent when an error occurs
type ErrorMessage struct {
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
	Fatal   bool      `json:"fatal"` // if true, connection should be closed
}

// ProtocolError represents a protocol-level error
type ProtocolError struct {
	Code    ErrorCode
	Message string
	Fatal   bool
}

// Error implements the error interface
func (e *ProtocolError) Error() string {
	if e.Fatal {
		return fmt.Sprintf("protocol error %d (fatal): %s", e.Code, e.Message)
	}
	return fmt.Sprintf("protocol error %d: %s", e.Code, e.Message)
}

// NewProtocolError creates a new ProtocolError
func NewProtocolError(code ErrorCode, message string, fatal bool) *ProtocolError {
	return &ProtocolError{
		Code:    code,
		Message: message,
		Fatal:   fatal,
	}
}

// IsProtocolError checks if an error is a ProtocolError
func IsProtocolError(err error) bool {
	var pe *ProtocolError
	return errors.As(err, &pe)
}

// GetProtocolError extracts a ProtocolError from an error if present
func GetProtocolError(err error) (*ProtocolError, bool) {
	var pe *ProtocolError
	if errors.As(err, &pe) {
		return pe, true
	}
	return nil, false
}
