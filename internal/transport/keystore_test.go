package transport

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseKeyID(t *testing.T) {
	ok := []string{"acme", "a.b-c_1", "Globex42"}
	for _, s := range ok {
		id, err := ParseKeyID(s)
		if err != nil || string(id) != s {
			t.Fatalf("ParseKeyID(%q)=%q %v", s, id, err)
		}
	}
	for _, s := range []string{"", "../x", "a/b", "localhost", "LocalHost", ".hidden", "-bad"} {
		if _, err := ParseKeyID(s); err == nil {
			t.Fatalf("ParseKeyID(%q) should fail", s)
		}
	}
}

func TestKeyIDFromFilename(t *testing.T) {
	id, err := KeyIDFromFilename("acme.key")
	if err != nil || id != "acme" {
		t.Fatalf("got %q %v", id, err)
	}
	if _, err := KeyIDFromFilename("localhost.key"); err == nil {
		t.Fatal("localhost.key must not be a customer id")
	}
	id, err = KeyIDFromFilename("default.key")
	if err != nil || id != "default" {
		t.Fatalf("default.key: %q %v", id, err)
	}
}

func TestLoadKeyStore(t *testing.T) {
	dir := t.TempDir()
	acmePSK := []byte("0123456789abcdef")
	globexPSK := []byte("globex-psk-16byt!")
	defaultPSK := []byte("default-psk-16byt")
	if err := os.WriteFile(filepath.Join(dir, "acme.key"), append(acmePSK, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "globex.key"), globexPSK, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "readme.txt"), acmePSK, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "subdir.key"), 0700); err != nil {
		t.Fatal(err)
	}

	s, err := LoadKeyStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Get("readme"); ok {
		t.Fatal("non-.key file loaded")
	}
	got, ok := s.Get("acme")
	if !ok || string(got) != string(acmePSK) {
		t.Fatalf("acme: %q %v", got, ok)
	}
	got, ok = s.Get("globex")
	if !ok || string(got) != string(globexPSK) {
		t.Fatalf("globex: %q %v", got, ok)
	}
	if _, _, ok := s.Default(); ok {
		t.Fatal("no default.key")
	}
	ids := s.IDs()
	if len(ids) != 2 {
		t.Fatalf("IDs=%v", ids)
	}

	if err := os.WriteFile(filepath.Join(dir, "default.key"), defaultPSK, 0600); err != nil {
		t.Fatal(err)
	}
	s, err = LoadKeyStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	id, def, ok := s.Default()
	if !ok || id != "default" || string(def) != string(defaultPSK) {
		t.Fatalf("Default: %q %q %v", id, def, ok)
	}
}

func TestLoadKeyStore_ShortPSK(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "acme.key"), []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyStore(dir); err == nil {
		t.Fatal("short PSK should fail")
	}
}

func TestLoadKeyStore_DuplicatePSK(t *testing.T) {
	dir := t.TempDir()
	psk := []byte("0123456789abcdef")
	if err := os.WriteFile(filepath.Join(dir, "acme.key"), append(psk, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "globex.key"), psk, 0600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadKeyStore(dir)
	if err == nil {
		t.Fatal("duplicate PSK should fail")
	}
	if !strings.Contains(err.Error(), "duplicate PSK in acme.key and globex.key") &&
		!strings.Contains(err.Error(), "duplicate PSK in globex.key and acme.key") {
		t.Fatalf("want duplicate PSK error naming both files, got %v", err)
	}
}

func TestLoadKeyStore_RejectsRelayTokenMagic(t *testing.T) {
	dir := t.TempDir()
	body := []byte("fetchy-relay-token-v1\n" + strings.Repeat("A", 44) + "\n")
	if err := os.WriteFile(filepath.Join(dir, "lab-ams.key"), body, 0600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadKeyStore(dir)
	if err == nil {
		t.Fatal("token magic in a .key file must fail")
	}
	if !strings.Contains(err.Error(), "fetchy-relay-token-v1") {
		t.Fatalf("got %v", err)
	}
}

func TestLoadKeyStore_WorldReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows")
	}
	t.Setenv("FETCHY_INSECURE_KEY_PERMS", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "acme.key")
	if err := os.WriteFile(path, []byte("0123456789abcdef"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadKeyStore(dir)
	if err == nil {
		t.Fatal("world-readable key should fail")
	}
	if !strings.Contains(err.Error(), "group/world readable") {
		t.Fatalf("got %v", err)
	}

	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	_, err = LoadKeyStore(dir)
	if err == nil {
		t.Fatal("group-readable key should fail")
	}

	t.Setenv("FETCHY_INSECURE_KEY_PERMS", "1")
	s, err := LoadKeyStore(dir)
	if err != nil {
		t.Fatalf("FETCHY_INSECURE_KEY_PERMS=1 should allow group-readable key: %v", err)
	}
	if _, ok := s.Get("acme"); !ok {
		t.Fatal("acme key missing after override")
	}
}
