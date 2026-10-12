package protocol

import (
	"crypto/sha256"

	"github.com/google/uuid"
)

// SessionIDBytes converts a session ID string to the 16-byte join identifier.
// A standard hyphenated UUID (8-4-4-4-12 hex) is parsed to its 16 raw bytes.
// Any other string is SHA-256 hashed and the first 16 bytes are used.
func SessionIDBytes(id string) [16]byte {
	var out [16]byte
	if isHyphenatedUUID(id) {
		if u, err := uuid.Parse(id); err == nil {
			copy(out[:], u[:])
			return out
		}
	}
	sum := sha256.Sum256([]byte(id))
	copy(out[:], sum[:16])
	return out
}

func isHyphenatedUUID(id string) bool {
	if len(id) != 36 {
		return false
	}
	if id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		return false
	}
	for i := 0; i < 36; i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}
