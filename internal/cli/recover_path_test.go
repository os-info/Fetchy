package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestSafeRecoverOutput_StripsTraversal(t *testing.T) {
	p, err := safeRecoverOutput("", "../etc/cron.d/pwn", "recovered_mft_1.bin")
	if err != nil {
		t.Fatal(err)
	}
	if p != "pwn" && p != "recovered_mft_1.bin" {
		t.Fatalf("got %q", p)
	}
	if strings.Contains(p, "..") || filepath.IsAbs(p) {
		t.Fatalf("unsafe %q", p)
	}
}

func TestSafeRecoverOutput_FallbackOnDotDot(t *testing.T) {
	for _, name := range []string{"", ".", "..", `..\`, `C:\`} {
		p, err := safeRecoverOutput("", name, "recovered_mft_1.bin")
		if err != nil {
			t.Fatalf("name %q: %v", name, err)
		}
		if p != "recovered_mft_1.bin" {
			t.Fatalf("name %q: got %q, want fallback", name, p)
		}
	}
}

func TestSafeRecoverOutput_OperatorPathUnchanged(t *testing.T) {
	p, err := safeRecoverOutput("/tmp/out.bin", "../etc/cron.d/pwn", "recovered_mft_1.bin")
	if err != nil {
		t.Fatal(err)
	}
	if p != "/tmp/out.bin" {
		t.Fatalf("got %q", p)
	}
}
