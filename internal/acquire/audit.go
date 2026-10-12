// internal/acquire/audit.go
package acquire

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// AuditTrail writes HMAC-signed, hash-chained log entries.
// Each entry includes an HMAC computed over (entry_text + previous_hmac),
// creating a tamper-evident chain. Modifying any entry invalidates all
// subsequent HMACs.
type AuditTrail struct {
	file     *os.File
	key      []byte
	prevHMAC string // hex-encoded HMAC of previous entry
	mu       sync.Mutex
}

// NewAuditTrail creates a new audit trail log file.
func NewAuditTrail(path string, hmacKey []byte) (*AuditTrail, error) {
	// SECURITY: Enforce minimum HMAC key length (M10 — MEDIUM).
	if len(hmacKey) < 16 {
		return nil, fmt.Errorf("HMAC key must be at least 16 bytes, got %d", len(hmacKey))
	}
	// SECURITY: Use O_EXCL to prevent overwriting existing audit trails (M9).
	// Use 0600 to restrict access to owner only (M8).
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if os.IsExist(err) {
			return nil, fmt.Errorf("audit log already exists at %s — refusing to overwrite (forensic integrity)", path)
		}
		return nil, fmt.Errorf("failed to create audit log: %w", err)
	}
	// Copy the key so that zeroing on Close() doesn't affect the caller's slice.
	keyCopy := make([]byte, len(hmacKey))
	copy(keyCopy, hmacKey)
	return &AuditTrail{
		file:     f,
		key:      keyCopy,
		prevHMAC: strings.Repeat("0", 64), // initial chain value
	}, nil
}

// Log writes a timestamped, HMAC-signed entry to the audit trail.
// SECURITY: Returns an error if the write fails (H9 — HIGH).
func (a *AuditTrail) Log(level, message string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	timestamp := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	entry := fmt.Sprintf("%s [%s] %s", timestamp, level, message)

	// HMAC = HMAC-SHA256(key, entry + prevHMAC)
	mac := hmac.New(sha256.New, a.key)
	// SECURITY: Use length-prefixed inputs to prevent concatenation collisions (M5 — MEDIUM).
	mac.Write([]byte(fmt.Sprintf("%d:%s:%s", len(entry), entry, a.prevHMAC)))
	entryHMAC := hex.EncodeToString(mac.Sum(nil))

	line := fmt.Sprintf("%s hmac=%s\n", entry, entryHMAC)
	if _, err := a.file.WriteString(line); err != nil {
		return fmt.Errorf("audit log write failed: %w", err)
	}
	a.prevHMAC = entryHMAC
	return nil
}

// Close flushes and closes the audit trail.
// SECURITY: Zeros the HMAC key material (M3 — MEDIUM).
func (a *AuditTrail) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range a.key {
		a.key[i] = 0
	}
	return a.file.Close()
}

// VerifyAuditTrail checks that the HMAC chain is intact.
// Returns (valid, first_bad_line, error).
// If valid is true, the entire chain is intact and first_bad_line is 0.
// If valid is false, first_bad_line is the 1-based line number of the first tampered entry.
func VerifyAuditTrail(path string, hmacKey []byte) (bool, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, 0, fmt.Errorf("failed to open audit log: %w", err)
	}
	defer f.Close()

	prevHMAC := strings.Repeat("0", 64)
	scanner := bufio.NewScanner(f)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := scanner.Text()

		// Split line into entry and HMAC
		hmacIdx := strings.LastIndex(line, " hmac=")
		if hmacIdx == -1 {
			return false, lineNum, nil
		}

		entry := line[:hmacIdx]
		recordedHMAC := line[hmacIdx+6:] // after " hmac="

		// Recompute HMAC
		mac := hmac.New(sha256.New, hmacKey)
		// SECURITY: Use length-prefixed inputs to prevent concatenation collisions (M5 — MEDIUM).
		mac.Write([]byte(fmt.Sprintf("%d:%s:%s", len(entry), entry, prevHMAC)))
		expectedHMAC := hex.EncodeToString(mac.Sum(nil))

		if !hmac.Equal([]byte(recordedHMAC), []byte(expectedHMAC)) {
			return false, lineNum, nil
		}

		prevHMAC = recordedHMAC
	}

	if err := scanner.Err(); err != nil {
		return false, 0, fmt.Errorf("error reading audit log: %w", err)
	}

	return true, 0, nil
}
