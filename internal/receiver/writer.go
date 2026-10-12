package receiver

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/os-info/Fetchy/internal/manifest"
)

// SECURITY: safeFileMode strips setuid, setgid, sticky bits and caps at 0755.
// Never trust file modes from a remote manifest (C3 — CRITICAL).
func safeFileMode(mode os.FileMode) os.FileMode {
	mode &^= os.ModeSetuid | os.ModeSetgid | os.ModeSticky
	return mode & 0755
}

// safeDirMode returns a safe directory permission mode, ensuring owner rwx.
func safeDirMode(mode os.FileMode) os.FileMode {
	mode &^= os.ModeSetuid | os.ModeSetgid | os.ModeSticky
	return mode&0755 | 0700
}

// ChunkWriter handles writing chunks to their destination files.
type ChunkWriter struct {
	outputDir string
	manifest  *manifest.Manifest

	mu     sync.Mutex
	files  map[int]*os.File // file handles cache indexed by file index
	closed bool
}

// NewChunkWriter creates a new ChunkWriter.
func NewChunkWriter(outputDir string, m *manifest.Manifest) *ChunkWriter {
	return &ChunkWriter{
		outputDir: outputDir,
		manifest:  m,
		files:     make(map[int]*os.File),
	}
}

// WriteChunk writes chunk data to the appropriate file at the correct offset.
func (w *ChunkWriter) WriteChunk(fileIndex, chunkIndex int, data []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return fmt.Errorf("writer is closed")
	}

	// Validate file index
	if fileIndex < 0 || fileIndex >= len(w.manifest.Files) {
		return fmt.Errorf("invalid file index: %d", fileIndex)
	}

	fileMeta := w.manifest.Files[fileIndex]

	// Skip directories
	if fileMeta.IsDir {
		return fmt.Errorf("cannot write chunk to directory: %s", fileMeta.Path)
	}

	// Validate chunk index
	if chunkIndex < 0 || chunkIndex >= len(fileMeta.Chunks) {
		return fmt.Errorf("invalid chunk index: %d for file %s", chunkIndex, fileMeta.Path)
	}

	return w.writeAtLocked(fileIndex, fileMeta.Chunks[chunkIndex].Offset, data)
}

// WriteAt writes data into the file at the given byte offset.
// Truncate on first open is preallocation only — it does not mark a have-bit.
func (w *ChunkWriter) WriteAt(fileIndex int, offset int64, data []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return fmt.Errorf("writer is closed")
	}
	if fileIndex < 0 || fileIndex >= len(w.manifest.Files) {
		return fmt.Errorf("invalid file index: %d", fileIndex)
	}
	if w.manifest.Files[fileIndex].IsDir {
		return fmt.Errorf("cannot write to directory: %s", w.manifest.Files[fileIndex].Path)
	}
	return w.writeAtLocked(fileIndex, offset, data)
}

// ReadAt reads from an open destination file. Opens the file if needed.
func (w *ChunkWriter) ReadAt(fileIndex int, offset int64, data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return 0, fmt.Errorf("writer is closed")
	}
	f, err := w.getFileHandle(fileIndex)
	if err != nil {
		return 0, err
	}
	return f.ReadAt(data, offset)
}

// Sync fsyncs the destination file for fileIndex.
func (w *ChunkWriter) Sync(fileIndex int) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return fmt.Errorf("writer is closed")
	}
	f, err := w.getFileHandle(fileIndex)
	if err != nil {
		return err
	}
	return f.Sync()
}

func (w *ChunkWriter) writeAtLocked(fileIndex int, offset int64, data []byte) error {
	file, err := w.getFileHandle(fileIndex)
	if err != nil {
		return err
	}
	n, err := file.WriteAt(data, offset)
	if err != nil {
		return fmt.Errorf("failed to write at offset %d: %w", offset, err)
	}
	if n != len(data) {
		return fmt.Errorf("incomplete write: wrote %d of %d bytes", n, len(data))
	}
	return nil
}

// getFileHandle returns the file handle for the given file index, opening it if necessary.
// Caller must hold w.mu.
func (w *ChunkWriter) getFileHandle(fileIndex int) (*os.File, error) {
	// Check cache
	if f, ok := w.files[fileIndex]; ok {
		return f, nil
	}

	fileMeta := w.manifest.Files[fileIndex]
	filePath := filepath.Join(w.outputDir, fileMeta.Path)
	if err := destWithinRoot(w.outputDir, filePath); err != nil {
		return nil, err
	}

	// Ensure parent directory exists
	dir := filepath.Dir(filePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create directory %s: %w", dir, err)
	}

	// SECURITY: Open with O_NOFOLLOW on unix (L-3), then verify no symlink race (C5).
	f, err := openDestFile(filePath, safeFileMode(os.FileMode(fileMeta.Mode)))
	if err != nil {
		return nil, fmt.Errorf("failed to open file %s: %w", filePath, err)
	}

	// SECURITY: Verify we didn't follow a symlink (TOCTOU defense — C5).
	// Compare Lstat (path) with Fstat (open fd) — if they differ, a symlink was swapped in.
	pathInfo, lstatErr := os.Lstat(filePath)
	fdInfo, fstatErr := f.Stat()
	if lstatErr != nil || fstatErr != nil || !os.SameFile(pathInfo, fdInfo) {
		f.Close()
		return nil, fmt.Errorf("symlink detected at %s — refusing to write (potential attack)", filePath)
	}

	// Pre-allocate file size if possible
	if fileMeta.Size > 0 {
		if err := f.Truncate(fileMeta.Size); err != nil {
			// Non-fatal, just means we can't pre-allocate
			_ = err
		}
	}

	// Cache handle
	w.files[fileIndex] = f

	return f, nil
}

// Finalize closes all file handles and verifies file sizes.
func (w *ChunkWriter) Finalize() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return nil
	}

	w.closed = true

	var firstErr error

	// Close all cached file handles
	for idx, f := range w.files {
		if err := f.Sync(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("failed to sync file %d: %w", idx, err)
		}

		if err := f.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("failed to close file %d: %w", idx, err)
		}
	}

	// Clear the cache
	w.files = make(map[int]*os.File)

	// Verify file sizes
	for _, fileMeta := range w.manifest.Files {
		if fileMeta.IsDir {
			continue
		}

		filePath := filepath.Join(w.outputDir, fileMeta.Path)
		info, err := os.Stat(filePath)
		if err != nil {
			// Size-0 files are created at complete, not during CreateDirectories.
			if fileMeta.Size == 0 && os.IsNotExist(err) {
				continue
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("failed to stat file %s: %w", filePath, err)
			}
			continue
		}

		if info.Size() != fileMeta.Size {
			if firstErr == nil {
				firstErr = fmt.Errorf("file size mismatch for %s: expected %d, got %d",
					filePath, fileMeta.Size, info.Size())
			}
		}
	}

	return firstErr
}

// CreateDirectories creates the directory structure from the manifest.
func (w *ChunkWriter) CreateDirectories() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return fmt.Errorf("writer is closed")
	}

	// Create output directory if it doesn't exist
	if err := os.MkdirAll(w.outputDir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	// SECURITY: Create directories with safe permissions (C3 — CRITICAL).
	for _, fileMeta := range w.manifest.Files {
		if fileMeta.IsDir {
			dirPath := filepath.Join(w.outputDir, fileMeta.Path)
			if err := destWithinRoot(w.outputDir, dirPath); err != nil {
				return err
			}
			if err := os.MkdirAll(dirPath, safeDirMode(os.FileMode(fileMeta.Mode))); err != nil {
				return fmt.Errorf("failed to create directory %s: %w", dirPath, err)
			}
		}
	}

	// Also ensure parent directories exist for all files
	for _, fileMeta := range w.manifest.Files {
		if !fileMeta.IsDir {
			path := filepath.Join(w.outputDir, fileMeta.Path)
			if err := destWithinRoot(w.outputDir, path); err != nil {
				return err
			}
			dirPath := filepath.Dir(path)
			if err := os.MkdirAll(dirPath, 0755); err != nil {
				return fmt.Errorf("failed to create parent directory %s: %w", dirPath, err)
			}
		}
	}

	return nil
}

// createEmptyDestFile writes a size-0 dest file at complete time (not during
// CreateDirectories, which must not pre-create empty files — M-5).
func createEmptyDestFile(root, rel string, mode os.FileMode) error {
	path := filepath.Join(root, rel)
	if err := destWithinRoot(root, path); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink detected at %s — refusing to write (potential attack)", path)
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := openDestFile(path, safeFileMode(mode))
	if err != nil {
		return err
	}
	return f.Close()
}

// destWithinRoot rejects dest (or any symlink prefix of dest) that leaves root.
func destWithinRoot(root, dest string) error {
	root = filepath.Clean(root)
	dest = filepath.Clean(dest)
	if pathEscapes(root, dest) {
		return fmt.Errorf("path %s escapes output directory", dest)
	}
	for cur := dest; ; {
		if info, err := os.Lstat(cur); err == nil && info.Mode()&os.ModeSymlink != 0 {
			resolved, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return fmt.Errorf("symlink detected at %s — refusing to write (potential attack)", cur)
			}
			if pathEscapes(root, resolved) {
				return fmt.Errorf("symlink detected at %s — refusing to write (potential attack)", cur)
			}
		}
		if cur == root {
			break
		}
		next := filepath.Dir(cur)
		if next == cur || pathEscapes(root, next) {
			break
		}
		cur = next
	}
	return nil
}

func pathEscapes(root, path string) bool {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(path))
	if err != nil {
		return true
	}
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// OutputPath returns the full path for a file from the manifest.
func (w *ChunkWriter) OutputPath(fileIndex int) (string, error) {
	if fileIndex < 0 || fileIndex >= len(w.manifest.Files) {
		return "", fmt.Errorf("invalid file index: %d", fileIndex)
	}

	return filepath.Join(w.outputDir, w.manifest.Files[fileIndex].Path), nil
}
