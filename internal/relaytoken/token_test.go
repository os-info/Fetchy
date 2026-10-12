package relaytoken

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/os-info/Fetchy/internal/transport"
)

func TestFormatParseRoundTrip(t *testing.T) {
	secret := bytes.Repeat([]byte{0xab}, 32)
	raw, err := Format(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(raw, []byte(Magic+"\n")) {
		t.Fatalf("missing magic header:\n%s", raw)
	}
	tok, err := ParseBytes("lab-ams", raw)
	if err != nil {
		t.Fatal(err)
	}
	if tok.ID != "lab-ams" || !bytes.Equal(tok.Secret, secret) {
		t.Fatalf("got id=%q secret=%x", tok.ID, tok.Secret)
	}

	hexRaw, err := Format(secret, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(hexRaw, []byte(hex.EncodeToString(secret))) {
		t.Fatalf("hex encoding missing:\n%s", hexRaw)
	}
	tok, err = ParseBytes("lab-ams", hexRaw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tok.Secret, secret) {
		t.Fatalf("hex round-trip: %x", tok.Secret)
	}
}

func TestParseBytes_RejectsMissingMagic(t *testing.T) {
	psk := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	if _, err := ParseBytes("lab-ams", []byte(psk+"\n")); err == nil {
		t.Fatal("bare PSK must not parse as a token")
	}
}

func TestFormat_RejectsShortSecret(t *testing.T) {
	if _, err := Format(bytes.Repeat([]byte{2}, 8), false); err == nil {
		t.Fatal("Format must reject 8-byte secret")
	}
}

func TestParseBytes_RejectsShortSecret(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 8))
	raw := []byte(Magic + "\n" + enc + "\n")
	if _, err := ParseBytes("lab-ams", raw); err == nil {
		t.Fatal("8-byte secret must fail")
	}
}

func TestIDFromFilename(t *testing.T) {
	id, err := IDFromFilename("lab-ams.token")
	if err != nil || id != "lab-ams" {
		t.Fatalf("got %q %v", id, err)
	}
	if _, err := IDFromFilename("foo.key"); err == nil {
		t.Fatal(".key must not be a token filename")
	}
	if _, err := IDFromFilename("localhost.token"); err == nil {
		t.Fatal("localhost.token is reserved")
	}
}

func TestLoadStore_AndDuplicateSecret(t *testing.T) {
	dir := t.TempDir()
	secret := bytes.Repeat([]byte{0x11}, 32)
	raw, err := Format(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lab-ams.token"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "readme.txt"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Len() != 1 {
		t.Fatalf("Len=%d", s.Len())
	}
	got, ok := s.Get("lab-ams")
	if !ok || !bytes.Equal(got, secret) {
		t.Fatalf("Get lab-ams: %x %v", got, ok)
	}

	if err := os.WriteFile(filepath.Join(dir, "lab-nyc.token"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStore(dir); err == nil {
		t.Fatal("duplicate secret must fail")
	}
}

func TestLoadStore_WorldReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows")
	}
	t.Setenv("FETCHY_INSECURE_KEY_PERMS", "")
	dir := t.TempDir()
	raw, err := Format(bytes.Repeat([]byte{0x22}, 32), false)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "lab-ams.token")
	if err := os.WriteFile(path, raw, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	_, err = LoadStore(dir)
	if err == nil {
		t.Fatal("world-readable token should fail")
	}
	if !strings.Contains(err.Error(), "group/world readable") {
		t.Fatalf("got %v", err)
	}
}

func TestALPNHelpers(t *testing.T) {
	id, err := ParseID("lab-ams")
	if err != nil {
		t.Fatal(err)
	}
	if got := RelayALPN(id); got != "fetchy-relay.lab-ams" {
		t.Fatalf("RelayALPN=%q", got)
	}
	if !IsPark([]string{ALPNPark, "h2"}) {
		t.Fatal("IsPark")
	}
	if IsPark([]string{"h2", "fetchy"}) {
		t.Fatal("sender ALPNs must not look like park")
	}
	if got := SlotFromALPN([]string{"h2", RelayALPN(id), "fetchy"}); got != id {
		t.Fatalf("SlotFromALPN=%q", got)
	}
	if got := SlotFromALPN([]string{"h2", "fetchy"}); got != "" {
		t.Fatalf("empty slot got %q", got)
	}
}

func TestParseFile_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	secret, err := transport.GeneratePSK(32)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Format(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "lab-ams.token")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	tok, err := ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if tok.ID != "lab-ams" || !bytes.Equal(tok.Secret, secret) {
		t.Fatalf("ParseFile: %+v", tok)
	}
}
