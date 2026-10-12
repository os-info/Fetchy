package sender

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuildManifest_ExcludePatterns(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "keep.bin"), []byte("keep"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "skip.tmp"), []byte("skip"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".git", "HEAD"), []byte("ref"), 0644); err != nil {
		t.Fatal(err)
	}
	logs := filepath.Join(dir, "logs")
	if err := os.Mkdir(logs, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logs, "app.log"), []byte("log"), 0644); err != nil {
		t.Fatal(err)
	}

	s := &Sender{config: Config{Exclude: []string{"*.tmp", ".git", "*.log"}}}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.buildManifest(dir, info)
	if err != nil {
		t.Fatal(err)
	}

	got := map[string]bool{}
	for _, f := range m.Files {
		got[filepath.ToSlash(f.Path)] = true
	}
	if !got["keep.bin"] {
		t.Fatalf("keep.bin missing: %+v", got)
	}
	if got["skip.tmp"] {
		t.Fatal("*.tmp should be excluded")
	}
	if got[".git"] || got[".git/HEAD"] {
		t.Fatal(".git tree should be excluded")
	}
	if got["logs/app.log"] {
		t.Fatal("*.log should be excluded")
	}
}

func TestBuildManifest_NoExcludeSendsAll(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.tmp"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	s := &Sender{}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.buildManifest(dir, info)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Files) == 0 {
		t.Fatal("expected a.tmp without --exclude")
	}
}
