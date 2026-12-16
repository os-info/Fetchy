package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/os-info/Fetchy/internal/hash"
)

// FeatureFinalVerify is the handshake feature for the end-to-end completion
// acknowledgement: a sender that negotiated it sends complete with
// CompleteWantVerify, and the receiver answers with one FrameFinalVerify after
// its final dest hash and finalize. Older peers do not list it.
const FeatureFinalVerify = "final-verify/1"

// SupportedFeatures is what this build offers in the handshake.
var SupportedFeatures = []string{FeatureFinalVerify}

// Complete payload values. Older receivers ignore the value.
const (
	CompleteOK         uint8 = 1 // all data sent; no answer expected (pre-final-verify)
	CompleteWantVerify uint8 = 2 // all data sent; answer with FrameFinalVerify
)

// Final verify results.
const (
	VerifyVerified = "verified" // every dest file hashed and matched the source digests (or every piece verified when no digests were announced)
	VerifyMismatch = "mismatch" // the dest hash of at least one file differs from the source digest
	VerifyFailed   = "failed"   // the receiver could not finalize (missing pieces or digests, I/O error)
)

// Final hash kinds.
const (
	FinalHashDigests = "digests-sha256" // SHA-256 over the canonical list of whole-file digests
	FinalHashPieces  = "pieces-sha256"  // SHA-256 over the per-piece SHA-256 list, in piece order
)

// FinalVerifyVersion is the payload version of FrameFinalVerify.
const FinalVerifyVersion = 1

// FinalVerify is the receiver's end-to-end completion result.
type FinalVerify struct {
	Version        int               `json:"v"`
	TransferID     string            `json:"transfer_id"`
	Result         string            `json:"result"`
	FinalHash      string            `json:"final_hash,omitempty"`
	FinalHashKind  string            `json:"final_hash_kind,omitempty"`
	Pieces         int               `json:"pieces"`
	Files          []hash.FileDigest `json:"files,omitempty"`
	FilesTruncated bool              `json:"files_truncated,omitempty"`
	Mismatched     []string          `json:"mismatched,omitempty"`
	Error          string            `json:"error,omitempty"`
	LogHead        string            `json:"log_head,omitempty"`
	Cached         bool              `json:"cached,omitempty"`
}

// EncodeFinalVerify serializes v, dropping per-file entries until the frame
// fits MaxV2Payload. FinalHash still covers every file.
func EncodeFinalVerify(v FinalVerify) ([]byte, error) {
	if v.Result == "" {
		return nil, fmt.Errorf("final verify: result required")
	}
	if v.Version == 0 {
		v.Version = FinalVerifyVersion
	}
	const limit = MaxV2Payload - 1
	if len(v.Error) > 4096 {
		v.Error = v.Error[:4096]
	}
	for {
		out, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		if len(out) <= limit {
			return out, nil
		}
		switch {
		case len(v.Files) > 0:
			v.Files = v.Files[:len(v.Files)/2]
			v.FilesTruncated = true
		case len(v.Mismatched) > 0:
			v.Mismatched = v.Mismatched[:len(v.Mismatched)/2]
			v.FilesTruncated = true
		default:
			return nil, fmt.Errorf("final verify: payload too large (%d bytes)", len(out))
		}
	}
}

// DecodeFinalVerify parses a FrameFinalVerify payload.
func DecodeFinalVerify(p []byte) (FinalVerify, error) {
	var v FinalVerify
	if err := json.Unmarshal(p, &v); err != nil {
		return FinalVerify{}, fmt.Errorf("final verify: %w", err)
	}
	if v.Version < 1 {
		return FinalVerify{}, fmt.Errorf("final verify: missing version")
	}
	switch v.Result {
	case VerifyVerified, VerifyMismatch, VerifyFailed:
	default:
		return FinalVerify{}, fmt.Errorf("final verify: unknown result %q", v.Result)
	}
	return v, nil
}

// DigestSetHash is the final hash over a set of whole-file digests: SHA-256
// of "path NUL algo NUL hex LF" lines, sorted by path then algorithm. Both
// sides compute it, the sender over its source digests and the receiver over
// its dest digests, so equal values mean every file matched. Digests without
// a value (dest-only) are skipped; ok is false when nothing is left.
func DigestSetHash(ds []hash.FileDigest) (sum string, ok bool) {
	type line struct{ path, algo, val string }
	var lines []line
	for _, d := range ds {
		for a, v := range d.Algos {
			if v == "" {
				continue
			}
			lines = append(lines, line{d.Path, a, strings.ToLower(v)})
		}
	}
	if len(lines) == 0 {
		return "", false
	}
	sort.Slice(lines, func(i, j int) bool {
		if lines[i].path != lines[j].path {
			return lines[i].path < lines[j].path
		}
		return lines[i].algo < lines[j].algo
	})
	h := sha256.New()
	for _, l := range lines {
		h.Write([]byte(l.path))
		h.Write([]byte{0})
		h.Write([]byte(l.algo))
		h.Write([]byte{0})
		h.Write([]byte(l.val))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

// PieceSetHash is SHA-256 over the per-piece SHA-256 values in piece order.
func PieceSetHash(pieces [][32]byte) string {
	h := sha256.New()
	for i := range pieces {
		h.Write(pieces[i][:])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// HasFeature reports whether list contains f.
func HasFeature(list []string, f string) bool {
	for _, x := range list {
		if x == f {
			return true
		}
	}
	return false
}

func intersectFeatures(offer, peer []string) []string {
	var out []string
	for _, f := range offer {
		if HasFeature(peer, f) {
			out = append(out, f)
		}
	}
	return out
}
