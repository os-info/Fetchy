package sender

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/os-info/Fetchy/internal/manifest"
)

// What the sender puts on the wire is its validated manifest: '/' paths on
// every OS (Validate used to store filepath.Clean's '\' form on Windows,
// which a Windows sender then sent).
func TestBuildManifest_WirePathsUseSlash(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"Jira/a b&c.html", "System Volume Information/EDP/x.bin"} {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	s := NewSender(Config{PieceSize: 256 << 10, BlockSize: 16 << 10})
	m, err := s.buildManifest(root, info)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"Jira": true, "Jira/a b&c.html": true, "System Volume Information": true,
		"System Volume Information/EDP": true, "System Volume Information/EDP/x.bin": true,
	}
	for _, f := range m.Files {
		if strings.Contains(f.Path, `\`) {
			t.Errorf("wire path %q has a backslash", f.Path)
		}
		if !want[f.Path] {
			t.Errorf("unexpected wire path %q", f.Path)
		}
		delete(want, f.Path)
	}
	if len(want) != 0 {
		t.Errorf("missing wire paths %v", want)
	}
}

// A Unix sender with a file literally named '..\evil' (legal there) must not
// put a path on the wire that a receiver reads as '../evil': its own
// Validate refuses the manifest.
func TestBuildManifest_BackslashTraversalNameRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip(`'\' is a separator on Windows; no such file name`)
	}
	for _, name := range []string{`..\evil`, `a\..\..\evil`} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(root)
		if err != nil {
			t.Fatal(err)
		}
		m, err := NewSender(Config{PieceSize: 256 << 10, BlockSize: 16 << 10}).buildManifest(root, info)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Validate(); !errors.Is(err, manifest.ErrPathTraversal) {
			t.Errorf("Validate with file %q = %v, want ErrPathTraversal", name, err)
		}
	}
}
