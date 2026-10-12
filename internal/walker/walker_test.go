package walker

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDefaultOptions(t *testing.T) {
	opts := DefaultOptions()
	if opts.ChunkSize <= 0 {
		t.Error("expected positive chunk size")
	}
	if opts.SymlinkMode != SymlinkIgnore {
		t.Error("expected SymlinkIgnore as default")
	}
	if opts.IncludeHidden {
		t.Error("expected IncludeHidden to be false by default")
	}
}

func TestWalkSingleFile(t *testing.T) {
	// Create a temp file
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "testfile.txt")
	content := []byte("hello world")
	if err := os.WriteFile(filePath, content, 0644); err != nil {
		t.Fatal(err)
	}

	opts := DefaultOptions()
	opts.IncludeHidden = true
	w := NewWalker(opts)

	m, err := w.Walk(filePath)
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	if len(m.Files) != 1 {
		t.Fatalf("expected 1 file, got %d", len(m.Files))
	}

	file := m.Files[0]
	if file.Path != "testfile.txt" {
		t.Errorf("expected path 'testfile.txt', got %q", file.Path)
	}
	if file.Size != int64(len(content)) {
		t.Errorf("expected size %d, got %d", len(content), file.Size)
	}
	if file.IsDir {
		t.Error("expected IsDir to be false")
	}
	if len(file.Chunks) != 1 {
		t.Errorf("expected 1 chunk, got %d", len(file.Chunks))
	}
}

func TestWalkDirectory(t *testing.T) {
	tmpDir := t.TempDir()

	// Create nested structure:
	// tmpDir/
	//   file1.txt
	//   subdir1/
	//     file2.txt
	//     subdir2/
	//       file3.txt

	if err := os.WriteFile(filepath.Join(tmpDir, "file1.txt"), []byte("file1"), 0644); err != nil {
		t.Fatal(err)
	}

	subdir1 := filepath.Join(tmpDir, "subdir1")
	if err := os.Mkdir(subdir1, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subdir1, "file2.txt"), []byte("file2"), 0644); err != nil {
		t.Fatal(err)
	}

	subdir2 := filepath.Join(subdir1, "subdir2")
	if err := os.Mkdir(subdir2, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subdir2, "file3.txt"), []byte("file3"), 0644); err != nil {
		t.Fatal(err)
	}

	opts := DefaultOptions()
	opts.IncludeHidden = true
	w := NewWalker(opts)

	m, err := w.Walk(tmpDir)
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	// Should have 2 directories + 3 files = 5 entries
	if len(m.Files) != 5 {
		t.Errorf("expected 5 entries, got %d", len(m.Files))
		for _, f := range m.Files {
			t.Logf("  - %s (dir=%v)", f.Path, f.IsDir)
		}
	}

	// Check total file size (5 + 5 + 5 = 15 bytes for the 3 files)
	// Note: directories also have sizes on the filesystem, so we check file sizes only
	var fileSize int64
	for _, f := range m.Files {
		if !f.IsDir {
			fileSize += f.Size
		}
	}
	if fileSize != 15 {
		t.Errorf("expected file size 15, got %d", fileSize)
	}
}

func TestExcludePatterns(t *testing.T) {
	tmpDir := t.TempDir()

	// Create files
	if err := os.WriteFile(filepath.Join(tmpDir, "keep.txt"), []byte("keep"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "exclude.tmp"), []byte("exclude"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "exclude.log"), []byte("exclude"), 0644); err != nil {
		t.Fatal(err)
	}

	opts := DefaultOptions()
	opts.IncludeHidden = true
	opts.ExcludePatterns = []string{"*.tmp", "*.log"}
	w := NewWalker(opts)

	m, err := w.Walk(tmpDir)
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	if len(m.Files) != 1 {
		t.Errorf("expected 1 file, got %d", len(m.Files))
		for _, f := range m.Files {
			t.Logf("  - %s", f.Path)
		}
	}

	if m.Files[0].Path != "keep.txt" {
		t.Errorf("expected keep.txt, got %s", m.Files[0].Path)
	}
}

func TestExcludeDirectoryPatterns(t *testing.T) {
	tmpDir := t.TempDir()

	// Create structure with .git directory
	gitDir := filepath.Join(tmpDir, ".git")
	if err := os.Mkdir(gitDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("git config"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(tmpDir, "main.go"), []byte("package main"), 0644); err != nil {
		t.Fatal(err)
	}

	opts := DefaultOptions()
	opts.IncludeHidden = true // Include hidden, but exclude .git specifically
	opts.ExcludePatterns = []string{".git"}
	w := NewWalker(opts)

	m, err := w.Walk(tmpDir)
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	// Should only have main.go
	if len(m.Files) != 1 {
		t.Errorf("expected 1 file, got %d", len(m.Files))
		for _, f := range m.Files {
			t.Logf("  - %s", f.Path)
		}
	}
}

func TestHiddenFiles(t *testing.T) {
	tmpDir := t.TempDir()

	// Create hidden and visible files
	if err := os.WriteFile(filepath.Join(tmpDir, ".hidden"), []byte("hidden"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "visible.txt"), []byte("visible"), 0644); err != nil {
		t.Fatal(err)
	}

	// Test with IncludeHidden = false (default)
	opts := DefaultOptions()
	w := NewWalker(opts)

	m, err := w.Walk(tmpDir)
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	if len(m.Files) != 1 {
		t.Errorf("expected 1 file (hidden excluded), got %d", len(m.Files))
	}

	// Test with IncludeHidden = true
	opts.IncludeHidden = true
	w = NewWalker(opts)

	m, err = w.Walk(tmpDir)
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	if len(m.Files) != 2 {
		t.Errorf("expected 2 files (hidden included), got %d", len(m.Files))
	}
}

func TestSymlinkIgnore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink tests not reliable on Windows")
	}

	tmpDir := t.TempDir()

	// Create a real file and a symlink
	realFile := filepath.Join(tmpDir, "real.txt")
	if err := os.WriteFile(realFile, []byte("real content"), 0644); err != nil {
		t.Fatal(err)
	}

	linkPath := filepath.Join(tmpDir, "link.txt")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Fatal(err)
	}

	opts := DefaultOptions()
	opts.IncludeHidden = true
	opts.SymlinkMode = SymlinkIgnore
	w := NewWalker(opts)

	m, err := w.Walk(tmpDir)
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	// Should only have the real file
	if len(m.Files) != 1 {
		t.Errorf("expected 1 file (symlink ignored), got %d", len(m.Files))
		for _, f := range m.Files {
			t.Logf("  - %s", f.Path)
		}
	}
}

func TestSymlinkFollow(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink tests not reliable on Windows")
	}

	tmpDir := t.TempDir()

	// Create a real file and a symlink
	realFile := filepath.Join(tmpDir, "real.txt")
	content := []byte("real content")
	if err := os.WriteFile(realFile, content, 0644); err != nil {
		t.Fatal(err)
	}

	linkPath := filepath.Join(tmpDir, "link.txt")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Fatal(err)
	}

	opts := DefaultOptions()
	opts.IncludeHidden = true
	opts.SymlinkMode = SymlinkFollow
	w := NewWalker(opts)

	m, err := w.Walk(tmpDir)
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	// Should have both files (symlink followed as regular file)
	if len(m.Files) != 2 {
		t.Errorf("expected 2 files (symlink followed), got %d", len(m.Files))
	}

	// Both should have the same size
	for _, f := range m.Files {
		if f.Size != int64(len(content)) {
			t.Errorf("file %s has wrong size: expected %d, got %d", f.Path, len(content), f.Size)
		}
	}
}

func TestSymlinkPreserve(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink tests not reliable on Windows")
	}

	tmpDir := t.TempDir()

	// Create a real file and a symlink
	realFile := filepath.Join(tmpDir, "real.txt")
	if err := os.WriteFile(realFile, []byte("real content"), 0644); err != nil {
		t.Fatal(err)
	}

	linkPath := filepath.Join(tmpDir, "link.txt")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Fatal(err)
	}

	opts := DefaultOptions()
	opts.IncludeHidden = true
	opts.SymlinkMode = SymlinkPreserve
	w := NewWalker(opts)

	m, err := w.Walk(tmpDir)
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	// Should have both entries
	if len(m.Files) != 2 {
		t.Errorf("expected 2 files (symlink preserved), got %d", len(m.Files))
	}
}

func TestEmptyDirectory(t *testing.T) {
	tmpDir := t.TempDir()

	// Create an empty subdirectory
	emptyDir := filepath.Join(tmpDir, "empty")
	if err := os.Mkdir(emptyDir, 0755); err != nil {
		t.Fatal(err)
	}

	opts := DefaultOptions()
	opts.IncludeHidden = true
	w := NewWalker(opts)

	m, err := w.Walk(tmpDir)
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	// Should have the empty directory entry
	if len(m.Files) != 1 {
		t.Errorf("expected 1 entry (empty dir), got %d", len(m.Files))
	}

	if !m.Files[0].IsDir {
		t.Error("expected entry to be a directory")
	}
}

func TestPermissionError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission tests not reliable on Windows")
	}
	if os.Getuid() == 0 {
		t.Skip("skipping permission test as root")
	}

	tmpDir := t.TempDir()

	// Create a readable file
	if err := os.WriteFile(filepath.Join(tmpDir, "readable.txt"), []byte("readable"), 0644); err != nil {
		t.Fatal(err)
	}

	// Create an unreadable directory
	unreadableDir := filepath.Join(tmpDir, "unreadable")
	if err := os.Mkdir(unreadableDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unreadableDir, "secret.txt"), []byte("secret"), 0644); err != nil {
		t.Fatal(err)
	}
	// Remove read permission
	if err := os.Chmod(unreadableDir, 0000); err != nil {
		t.Fatal(err)
	}
	// Ensure cleanup can happen
	t.Cleanup(func() {
		os.Chmod(unreadableDir, 0755)
	})

	opts := DefaultOptions()
	opts.IncludeHidden = true
	w := NewWalker(opts)

	m, err := w.Walk(tmpDir)
	if err != nil {
		t.Fatalf("Walk should handle permission errors gracefully: %v", err)
	}

	// Should have at least the readable file and the unreadable dir (but not its contents)
	foundReadable := false
	for _, f := range m.Files {
		if f.Path == "readable.txt" {
			foundReadable = true
		}
		// Should NOT contain secret.txt
		if f.Path == "secret.txt" || filepath.Base(f.Path) == "secret.txt" {
			t.Error("should not include files from unreadable directory")
		}
	}

	if !foundReadable {
		t.Error("should include readable.txt")
	}
}

func TestWalkWithCallback(t *testing.T) {
	tmpDir := t.TempDir()

	// Create some files
	if err := os.WriteFile(filepath.Join(tmpDir, "file1.txt"), []byte("file1"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "file2.txt"), []byte("file2"), 0644); err != nil {
		t.Fatal(err)
	}

	opts := DefaultOptions()
	opts.IncludeHidden = true
	w := NewWalker(opts)

	var paths []string
	err := w.WalkWithCallback(tmpDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		paths = append(paths, filepath.Base(path))
		return nil
	})

	if err != nil {
		t.Fatalf("WalkWithCallback failed: %v", err)
	}

	if len(paths) != 2 {
		t.Errorf("expected 2 paths, got %d: %v", len(paths), paths)
	}
}

func TestMatcherSimpleGlobs(t *testing.T) {
	m := NewMatcher([]string{"*.tmp", "*.log"})

	tests := []struct {
		path  string
		match bool
	}{
		{"file.tmp", true},
		{"file.log", true},
		{"file.txt", false},
		{"subdir/file.tmp", true},
		{"subdir/file.txt", false},
	}

	for _, tt := range tests {
		if got := m.Match(tt.path); got != tt.match {
			t.Errorf("Match(%q) = %v, want %v", tt.path, got, tt.match)
		}
	}
}

func TestMatcherDirectoryPatterns(t *testing.T) {
	m := NewMatcher([]string{".git", "node_modules"})

	tests := []struct {
		path  string
		match bool
	}{
		{".git", true},
		{".git/config", true},
		{"node_modules", true},
		{"node_modules/package/index.js", true},
		{"src/.git", true},
		{"myfile.txt", false},
	}

	for _, tt := range tests {
		if got := m.Match(tt.path); got != tt.match {
			t.Errorf("Match(%q) = %v, want %v", tt.path, got, tt.match)
		}
	}
}

func TestMatcherDoubleStarPatterns(t *testing.T) {
	m := NewMatcher([]string{"**/test/*", "**/build"})

	tests := []struct {
		path  string
		match bool
	}{
		{"test/file.txt", true},
		{"src/test/file.txt", true},
		{"build", true},
		{"src/build", true},
		{"testfile.txt", false},
	}

	for _, tt := range tests {
		if got := m.Match(tt.path); got != tt.match {
			t.Errorf("Match(%q) = %v, want %v", tt.path, got, tt.match)
		}
	}
}

func TestDefaultExcludes(t *testing.T) {
	m := NewMatcher(DefaultExcludes)

	tests := []struct {
		path  string
		match bool
	}{
		{".git", true},
		{".git/config", true},
		{".svn", true},
		{".DS_Store", true},
		{"Thumbs.db", true},
		{"file.swp", true},
		{"file.swo", true},
		{"file~", true},
		{"regular.txt", false},
	}

	for _, tt := range tests {
		if got := m.Match(tt.path); got != tt.match {
			t.Errorf("Match(%q) = %v, want %v", tt.path, got, tt.match)
		}
	}
}

func TestWalkNonExistentPath(t *testing.T) {
	opts := DefaultOptions()
	w := NewWalker(opts)

	_, err := w.Walk("/nonexistent/path/that/does/not/exist")
	if err == nil {
		t.Error("expected error for non-existent path")
	}
}

func TestManifestChunkSize(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.txt")
	if err := os.WriteFile(filePath, []byte("test"), 0644); err != nil {
		t.Fatal(err)
	}

	customChunkSize := int64(1024 * 1024) // 1MB
	opts := DefaultOptions()
	opts.ChunkSize = customChunkSize
	opts.IncludeHidden = true
	w := NewWalker(opts)

	m, err := w.Walk(filePath)
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	if m.ChunkSize != customChunkSize {
		t.Errorf("expected chunk size %d, got %d", customChunkSize, m.ChunkSize)
	}
}
