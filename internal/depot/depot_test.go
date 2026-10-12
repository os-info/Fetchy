package depot

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSafeJoin_RejectsTraversal(t *testing.T) {
	root := t.TempDir()
	if _, err := SafeJoin(root, "../etc/passwd"); err == nil {
		t.Fatal("expected traversal reject")
	}
	if _, err := SafeJoin(root, "/etc/passwd"); err == nil {
		t.Fatal("expected abs reject")
	}
	if _, err := SafeJoin(root, ""); err != nil {
		t.Fatal(err)
	}
}

func TestListAndOpen(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "win"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "win", "tool.exe"), []byte("mz"), 0644); err != nil {
		t.Fatal(err)
	}
	ents, err := List(root, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) < 1 {
		t.Fatal("expected entries")
	}
	found := false
	for _, e := range ents {
		if strings.ReplaceAll(e.Path, "\\", "/") == "win/tool.exe" && e.Size == 2 && !e.Dir {
			found = true
		}
	}
	if !found {
		t.Fatalf("listing %+v", ents)
	}
	p, err := SafeJoin(root, "win/tool.exe")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil || string(b) != "mz" {
		t.Fatalf("open %v %q", err, b)
	}

	resolved, err := ResolveFile(root, "win/tool.exe")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(resolved)
	if err != nil || string(got) != "mz" {
		t.Fatalf("ResolveFile %v %q", err, got)
	}
}

func TestResolveFile_RejectsSymlinkDir(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if _, err := ResolveFile(root, "link/secret"); err == nil {
		t.Fatal("symlink dir escape must be rejected")
	}
}

func TestResolveFile_RejectsFileSymlink(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "x")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if _, err := ResolveFile(root, "x"); err == nil {
		t.Fatal("file symlink must be rejected")
	}
}
