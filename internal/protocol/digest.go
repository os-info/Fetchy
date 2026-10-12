package protocol

import (
	"encoding/json"
	"fmt"

	"github.com/os-info/Fetchy/internal/hash"
)

// EncodeDigest serializes a whole-file digest announcement.
func EncodeDigest(d hash.FileDigest) ([]byte, error) {
	if d.Path == "" {
		return nil, fmt.Errorf("digest: path required")
	}
	if len(d.Algos) == 0 {
		return nil, fmt.Errorf("digest: no algorithms")
	}
	return json.Marshal(d)
}

// DecodeDigest parses a FrameDigest payload.
func DecodeDigest(p []byte) (hash.FileDigest, error) {
	var d hash.FileDigest
	if err := json.Unmarshal(p, &d); err != nil {
		return hash.FileDigest{}, fmt.Errorf("digest: %w", err)
	}
	if d.Path == "" || len(d.Algos) == 0 {
		return hash.FileDigest{}, fmt.Errorf("digest: missing path or algos")
	}
	return d, nil
}
