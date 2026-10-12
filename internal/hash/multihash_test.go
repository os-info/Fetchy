package hash

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestMultiHasher(t *testing.T) {
	data := []byte("The quick brown fox jumps over the lazy dog")

	h := NewMultiHasher()
	n, err := h.Write(data)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(data) {
		t.Errorf("wrote %d, want %d", n, len(data))
	}

	result := h.Finish()

	// Verify against stdlib
	expectedMD5 := md5.Sum(data)
	expectedSHA1 := sha1.Sum(data)
	expectedSHA256 := sha256.Sum256(data)

	if result.MD5 != hex.EncodeToString(expectedMD5[:]) {
		t.Errorf("MD5 mismatch: got %s", result.MD5)
	}
	if result.SHA1 != hex.EncodeToString(expectedSHA1[:]) {
		t.Errorf("SHA1 mismatch: got %s", result.SHA1)
	}
	if result.SHA256 != hex.EncodeToString(expectedSHA256[:]) {
		t.Errorf("SHA256 mismatch: got %s", result.SHA256)
	}
}

func TestMultiHasher_StreamingLargeData(t *testing.T) {
	h := NewMultiHasher()
	chunk := bytes.Repeat([]byte("A"), 4096)

	for i := 0; i < 256; i++ { // 1MB total
		h.Write(chunk)
	}

	result := h.Finish()
	if result.MD5 == "" || result.SHA1 == "" || result.SHA256 == "" {
		t.Error("expected non-empty hashes")
	}
	if result.BytesHashed != 4096*256 {
		t.Errorf("BytesHashed = %d, want %d", result.BytesHashed, 4096*256)
	}
}
