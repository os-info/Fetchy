package hash

import (
	"encoding"
	"fmt"
	"time"
)

// HasherState is a FileHasher frozen after Bytes bytes: the marshaled
// internal state of each algorithm (crypto/sha256 and sha3 implement
// encoding.BinaryMarshaler). Restoring it and writing the rest of the input
// gives the same digest as hashing the whole input in one pass, so a resumed
// transfer finishes a true whole-file digest without reading the hashed
// prefix again.
type HasherState struct {
	Algos   []string  `json:"algos"`
	Bytes   int64     `json:"bytes"`
	Started time.Time `json:"started"`
	States  [][]byte  `json:"states"`
}

// Bytes is the number of bytes written so far.
func (h *FileHasher) Bytes() int64 { return h.bytes }

// State freezes the hasher. The hasher stays usable.
func (h *FileHasher) State() (HasherState, error) {
	st := HasherState{
		Algos:   append([]string(nil), h.algos...),
		Bytes:   h.bytes,
		Started: h.start,
		States:  make([][]byte, len(h.hashes)),
	}
	for i, hh := range h.hashes {
		m, ok := hh.(encoding.BinaryMarshaler)
		if !ok {
			return HasherState{}, fmt.Errorf("digest %s: state cannot be saved", h.algos[i])
		}
		b, err := m.MarshalBinary()
		if err != nil {
			return HasherState{}, fmt.Errorf("digest %s: %w", h.algos[i], err)
		}
		st.States[i] = b
	}
	return st, nil
}

// RestoreFileHasher rebuilds a hasher from State. The algorithms must be
// exactly algos, in order.
func RestoreFileHasher(algos []string, st HasherState) (*FileHasher, error) {
	if len(st.Algos) != len(algos) || len(st.States) != len(algos) || st.Bytes < 0 {
		return nil, fmt.Errorf("hasher state: algorithm mismatch")
	}
	for i := range algos {
		if st.Algos[i] != algos[i] {
			return nil, fmt.Errorf("hasher state: algorithm mismatch")
		}
	}
	h, err := NewFileHasher(algos)
	if err != nil {
		return nil, err
	}
	for i, hh := range h.hashes {
		u, ok := hh.(encoding.BinaryUnmarshaler)
		if !ok {
			return nil, fmt.Errorf("digest %s: state cannot be restored", algos[i])
		}
		if err := u.UnmarshalBinary(st.States[i]); err != nil {
			return nil, fmt.Errorf("digest %s: %w", algos[i], err)
		}
	}
	h.bytes = st.Bytes
	if !st.Started.IsZero() {
		h.start = st.Started
	}
	return h, nil
}
