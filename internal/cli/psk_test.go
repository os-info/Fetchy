package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLoadPSK_KeyFilePerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows")
	}
	t.Setenv("BH_PSK", "")
	t.Setenv("FETCHY_INSECURE_KEY_PERMS", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "acme.key")
	psk := []byte("0123456789abcdef")
	if err := os.WriteFile(path, psk, 0600); err != nil {
		t.Fatal(err)
	}

	got, err := loadPSK("", path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(psk) {
		t.Fatalf("got %q", got)
	}

	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	_, err = loadPSK("", path)
	if err == nil {
		t.Fatal("world-readable --key-file should fail")
	}
	if !strings.Contains(err.Error(), "group/world readable") {
		t.Fatalf("got %v", err)
	}

	t.Setenv("FETCHY_INSECURE_KEY_PERMS", "1")
	got, err = loadPSK("", path)
	if err != nil {
		t.Fatalf("FETCHY_INSECURE_KEY_PERMS=1 should allow world-readable key: %v", err)
	}
	if string(got) != string(psk) {
		t.Fatalf("got %q", got)
	}
}

func TestLoadPSK_KeyStillAccepted(t *testing.T) {
	t.Setenv("BH_PSK", "")
	got, err := loadPSK("0123456789abcdef", "")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "0123456789abcdef" {
		t.Fatalf("got %q", got)
	}
}
