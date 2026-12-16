package hash

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
)

// HashResult contains computed hashes. SHA-256 is authoritative;
// MD5 and SHA-1 are legacy and must not be used for identity.
type HashResult struct {
	MD5         string `json:"md5"`    // legacy, not for identity
	SHA1        string `json:"sha1"`   // legacy
	SHA256      string `json:"sha256"` // authoritative
	BytesHashed int64  `json:"bytes_hashed"`
}

// MultiHasher computes SHA-256 (authoritative) plus legacy MD5 and SHA-1.
type MultiHasher struct {
	md5    hash.Hash
	sha1   hash.Hash
	sha256 hash.Hash
	writer io.Writer
	bytes  int64
}

// NewMultiHasher creates a new MultiHasher
func NewMultiHasher() *MultiHasher {
	h := &MultiHasher{
		md5:    md5.New(),  // nosemgrep: go.lang.security.audit.crypto.use_of_weak_crypto.use-of-md5 -- forensic reference hash reported beside SHA-256 for matching against case records, not used for integrity or signatures
		sha1:   sha1.New(), // nosemgrep: go.lang.security.audit.crypto.use_of_weak_crypto.use-of-sha1 -- forensic reference hash reported beside SHA-256 for matching against case records, not used for integrity or signatures
		sha256: sha256.New(),
	}
	h.writer = io.MultiWriter(h.md5, h.sha1, h.sha256)
	return h
}

// Write implements io.Writer — feeds data to all three hash algorithms
func (h *MultiHasher) Write(p []byte) (int, error) {
	n, err := h.writer.Write(p)
	h.bytes += int64(n)
	return n, err
}

// Finish returns the computed hashes
func (h *MultiHasher) Finish() HashResult {
	return HashResult{
		MD5:         hex.EncodeToString(h.md5.Sum(nil)),
		SHA1:        hex.EncodeToString(h.sha1.Sum(nil)),
		SHA256:      hex.EncodeToString(h.sha256.Sum(nil)),
		BytesHashed: h.bytes,
	}
}

// Reader wraps an io.Reader and hashes all data read through it
func (h *MultiHasher) Reader(r io.Reader) io.Reader {
	return io.TeeReader(r, h)
}
