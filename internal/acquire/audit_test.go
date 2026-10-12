package acquire

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditTrail_BasicEntries(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "test.audit.log")
	key := []byte("test-hmac-key-at-least-32-bytes!")

	trail, err := NewAuditTrail(logPath, key)
	if err != nil {
		t.Fatal(err)
	}

	if err := trail.Log("INFO", "Acquisition started"); err != nil {
		t.Fatal(err)
	}
	if err := trail.Log("INFO", "Source device: /dev/sda (read-only)"); err != nil {
		t.Fatal(err)
	}
	if err := trail.Log("INFO", "Chunk 0 sent, hash verified"); err != nil {
		t.Fatal(err)
	}
	if err := trail.Log("INFO", "Acquisition complete"); err != nil {
		t.Fatal(err)
	}

	if err := trail.Close(); err != nil {
		t.Fatal(err)
	}

	// Read the log back
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 4 {
		t.Errorf("expected 4 lines, got %d", len(lines))
	}

	// Each line should have timestamp, level, message, and HMAC
	for _, line := range lines {
		if !strings.Contains(line, " [INFO] ") {
			t.Errorf("missing level in line: %s", line)
		}
		if !strings.Contains(line, " hmac=") {
			t.Errorf("missing HMAC in line: %s", line)
		}
	}
}

func TestAuditTrail_VerifyIntegrity(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "test.audit.log")
	key := []byte("test-hmac-key-at-least-32-bytes!")

	trail, err := NewAuditTrail(logPath, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := trail.Log("INFO", "Entry 1"); err != nil {
		t.Fatal(err)
	}
	if err := trail.Log("INFO", "Entry 2"); err != nil {
		t.Fatal(err)
	}
	if err := trail.Log("INFO", "Entry 3"); err != nil {
		t.Fatal(err)
	}
	trail.Close()

	// Verify chain integrity
	valid, badLine, err := VerifyAuditTrail(logPath, key)
	if err != nil {
		t.Fatal(err)
	}
	if !valid {
		t.Errorf("audit trail should be valid, failed at line %d", badLine)
	}
}

func TestAuditTrail_DetectTampering(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "test.audit.log")
	key := []byte("test-hmac-key-at-least-32-bytes!")

	trail, err := NewAuditTrail(logPath, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := trail.Log("INFO", "Entry 1"); err != nil {
		t.Fatal(err)
	}
	if err := trail.Log("INFO", "Entry 2"); err != nil {
		t.Fatal(err)
	}
	if err := trail.Log("INFO", "Entry 3"); err != nil {
		t.Fatal(err)
	}
	trail.Close()

	// Tamper with the file — change "Entry 2" to "TAMPERED"
	data, _ := os.ReadFile(logPath)
	tampered := strings.Replace(string(data), "Entry 2", "TAMPERED", 1)
	os.WriteFile(logPath, []byte(tampered), 0644)

	valid, badLine, err := VerifyAuditTrail(logPath, key)
	if err != nil {
		t.Fatal(err)
	}
	if valid {
		t.Error("tampered audit trail should be invalid")
	}
	if badLine != 2 {
		t.Errorf("tampering should be detected at line 2, got %d", badLine)
	}
}

func TestAuditTrail_WrongKey(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "test.audit.log")
	key := []byte("correct-key-at-least-32-bytes!!!")

	trail, err := NewAuditTrail(logPath, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := trail.Log("INFO", "Entry 1"); err != nil {
		t.Fatal(err)
	}
	trail.Close()

	wrongKey := []byte("wrong-key-at-least-32-bytes!!!!!")
	valid, _, err := VerifyAuditTrail(logPath, wrongKey)
	if err != nil {
		t.Fatal(err)
	}
	if valid {
		t.Error("wrong key should fail verification")
	}
}
