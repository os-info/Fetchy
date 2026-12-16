//go:build !windows

package acquire

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// An artifact the examiner cannot read (e.g. /etc/shadow without root) must
// be reported and skipped without corrupting the archive for later files.
func TestCollectArtifacts_UnreadableFileKeepsArchiveValid(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read mode-000 files")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "shadow")
	if err := os.WriteFile(locked, []byte("secret-bytes"), 0o000); err != nil {
		t.Fatal(err)
	}
	ok := filepath.Join(dir, "passwd")
	if err := os.WriteFile(ok, []byte("root:x:0:0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "tri.tar.gz")
	res, err := CollectArtifacts([]TriageArtifact{
		{Name: "shadow", SourcePath: locked, Category: "system"},
		{Name: "passwd", SourcePath: ok, Category: "system"},
	}, out)
	if err != nil {
		t.Fatalf("CollectArtifacts: %v", err)
	}
	if res.Collected != 1 || len(res.Errors) == 0 {
		t.Fatalf("collected=%d errors=%v, want 1 collected and an error for shadow", res.Collected, res.Errors)
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("archive corrupt after %v: %v", names, err)
		}
		if _, err := io.Copy(io.Discard, tr); err != nil {
			t.Fatalf("read %s: %v", h.Name, err)
		}
		names = append(names, h.Name)
	}
	if len(names) != 1 {
		t.Fatalf("entries = %v, want only the readable file", names)
	}
}
