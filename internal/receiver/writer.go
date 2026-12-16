package receiver

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/state"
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
//
// Writes and reads are positional (pwrite/pread) on a cached handle per
// file, so connections writing different pieces run in parallel. mu is held
// shared for I/O and exclusively only to open a file or to close the writer.
// An fsync of one file no longer blocks writes to it or to any other file.
type ChunkWriter struct {
	outputDir string
	manifest  *manifest.Manifest

	mu     sync.RWMutex
	files  map[int]*destFile // file handles cache indexed by file index
	closed bool

	// newDirs are directories with entries created since the last
	// SyncDirty (new files and the parents MkdirAll made). They are synced
	// with the next batch, before any journal record can point into them.
	dirMu   sync.Mutex
	newDirs map[string]struct{}

	// writeHook and syncHook, when set (tests), run before each write and
	// each data sync and can fail them.
	writeHook func(fileIndex int, offset int64, n int) error
	syncHook  func(fileIndex int) error
}

type destFile struct {
	f *os.File
	// dirty is set after every completed write and cleared by SyncDirty
	// just before it syncs the file, so a write that finishes after the
	// clear is synced by the next SyncDirty.
	dirty atomic.Bool
}

// preallocateFile reserves size bytes for f; a variable so tests can make
// the disk look full.
var preallocateFile = preallocate

// errDiskFull wraps ENOSPC from preallocation or a write.
func diskFullErr(path string, size int64, err error) error {
	if isNoSpace(err) {
		return fmt.Errorf("not enough disk space for %s (%d bytes): %w", path, size, err)
	}
	return err
}

// NewChunkWriter creates a new ChunkWriter.
func NewChunkWriter(outputDir string, m *manifest.Manifest) *ChunkWriter {
	return &ChunkWriter{
		outputDir: outputDir,
		manifest:  m,
		files:     make(map[int]*destFile),
	}
}

// WriteChunk writes chunk data to the appropriate file at the correct offset.
func (w *ChunkWriter) WriteChunk(fileIndex, chunkIndex int, data []byte) error {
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

	return w.writeAt(fileIndex, fileMeta.Chunks[chunkIndex].Offset, data)
}

// WriteAt writes data into the file at the given byte offset.
// Preallocation on first open does not mark a have-bit.
func (w *ChunkWriter) WriteAt(fileIndex int, offset int64, data []byte) error {
	if fileIndex < 0 || fileIndex >= len(w.manifest.Files) {
		return fmt.Errorf("invalid file index: %d", fileIndex)
	}
	if w.manifest.Files[fileIndex].IsDir {
		return fmt.Errorf("cannot write to directory: %s", w.manifest.Files[fileIndex].Path)
	}
	return w.writeAt(fileIndex, offset, data)
}

// ReadAt reads from an open destination file. Opens the file if needed.
func (w *ChunkWriter) ReadAt(fileIndex int, offset int64, data []byte) (int, error) {
	var n int
	err := w.withFile(fileIndex, func(df *destFile) error {
		var rerr error
		n, rerr = df.f.ReadAt(data, offset)
		return rerr
	})
	return n, err
}

// Sync makes the destination file for fileIndex durable.
func (w *ChunkWriter) Sync(fileIndex int) error {
	return w.withFile(fileIndex, func(df *destFile) error {
		df.dirty.Store(false)
		return state.Datasync(df.f)
	})
}

// SyncDirty makes every file written since the last SyncDirty durable
// (fdatasync). Data written before the call is durable when it returns nil.
// After an error the written data's state on disk is unknown: callers must
// not record any piece as durable on the strength of a later retry.
func (w *ChunkWriter) SyncDirty() error {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return fmt.Errorf("writer is closed")
	}
	w.dirMu.Lock()
	dirs := w.newDirs
	w.newDirs = nil
	w.dirMu.Unlock()
	for dir := range dirs {
		if err := state.SyncDir(dir); err != nil {
			w.noteNewDirs(dirs)
			return fmt.Errorf("failed to sync directory %s: %w", dir, err)
		}
	}
	for idx, df := range w.files {
		if !df.dirty.Swap(false) {
			continue
		}
		err := error(nil)
		if w.syncHook != nil {
			err = w.syncHook(idx)
		}
		if err == nil {
			err = state.Datasync(df.f)
		}
		if err != nil {
			df.dirty.Store(true)
			name := ""
			if idx >= 0 && idx < len(w.manifest.Files) {
				name = w.manifest.Files[idx].Path
			}
			return fmt.Errorf("failed to sync %s: %w", name, err)
		}
	}
	return nil
}

func (w *ChunkWriter) writeAt(fileIndex int, offset int64, data []byte) error {
	return w.withFile(fileIndex, func(df *destFile) error {
		return w.writeTo(df, fileIndex, offset, data)
	})
}

func (w *ChunkWriter) writeTo(df *destFile, fileIndex int, offset int64, data []byte) error {
	if w.writeHook != nil {
		if err := w.writeHook(fileIndex, offset, len(data)); err != nil {
			return fmt.Errorf("failed to write at offset %d: %w", offset, err)
		}
	}
	n, err := df.f.WriteAt(data, offset)
	if n > 0 {
		df.dirty.Store(true)
	}
	if err != nil {
		return fmt.Errorf("failed to write at offset %d: %w", offset, diskFullErr(w.manifest.Files[fileIndex].Path, int64(len(data)), err))
	}
	if n != len(data) {
		return fmt.Errorf("incomplete write: wrote %d of %d bytes", n, len(data))
	}
	return nil
}

// withFile runs fn on the open handle for fileIndex (opening it first if
// needed) with mu held shared, so I/O on any file runs in parallel and only
// an open or Finalize excludes it.
func (w *ChunkWriter) withFile(fileIndex int, fn func(df *destFile) error) error {
	if fileIndex < 0 || fileIndex >= len(w.manifest.Files) {
		return fmt.Errorf("invalid file index: %d", fileIndex)
	}
	for {
		found, err := w.tryWithFile(fileIndex, fn)
		if found || err != nil {
			return err
		}
		if err := w.openFile(fileIndex); err != nil {
			return err
		}
	}
}

func (w *ChunkWriter) tryWithFile(fileIndex int, fn func(df *destFile) error) (bool, error) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return true, fmt.Errorf("writer is closed")
	}
	df, ok := w.files[fileIndex]
	if !ok {
		return false, nil
	}
	return true, fn(df)
}

func (w *ChunkWriter) openFile(fileIndex int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return fmt.Errorf("writer is closed")
	}
	_, err := w.getFileHandle(fileIndex)
	return err
}

// getFileHandle returns the file handle for the given file index, opening it if necessary.
// Caller must hold w.mu exclusively.
func (w *ChunkWriter) getFileHandle(fileIndex int) (*destFile, error) {
	// Check cache
	if df, ok := w.files[fileIndex]; ok {
		return df, nil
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
	_, statErr := os.Lstat(filePath)
	created := os.IsNotExist(statErr)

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

	// Reserve the file's blocks up front (fallocate where supported), so a
	// full disk fails here, before any piece is written, instead of in the
	// middle of the transfer; existing data is kept. Filesystems without
	// fallocate get the old sparse Truncate.
	if fileMeta.Size > 0 {
		if err := preallocateFile(f, fileMeta.Size); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("failed to preallocate %s: %w", filePath, diskFullErr(fileMeta.Path, fileMeta.Size, err))
		}
		if fdInfo.Size() > fileMeta.Size {
			_ = f.Truncate(fileMeta.Size)
		}
	}

	// A piece recorded as durable must survive with its file: the new
	// directory entries (the file, and any parents MkdirAll created) are
	// synced by the next SyncDirty, before the batch's journal records.
	if created {
		w.noteNewDirs(dirChain(w.outputDir, dir))
	}

	df := &destFile{f: f}
	w.files[fileIndex] = df
	return df, nil
}

func (w *ChunkWriter) noteNewDirs(dirs map[string]struct{}) {
	w.dirMu.Lock()
	defer w.dirMu.Unlock()
	if w.newDirs == nil {
		w.newDirs = make(map[string]struct{}, len(dirs))
	}
	for d := range dirs {
		w.newDirs[d] = struct{}{}
	}
}

// dirChain is dir and each parent up to and including the parent of root:
// the directories whose entries make a new path under root durable.
func dirChain(root, dir string) map[string]struct{} {
	out := map[string]struct{}{}
	root = filepath.Clean(root)
	stop := filepath.Dir(root)
	for cur := filepath.Clean(dir); ; {
		out[cur] = struct{}{}
		if cur == stop || pathEscapes(stop, cur) {
			return out
		}
		next := filepath.Dir(cur)
		if next == cur {
			return out
		}
		cur = next
	}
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
	for idx, df := range w.files {
		if err := df.f.Sync(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("failed to sync file %d: %w", idx, err)
		}

		if err := df.f.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("failed to close file %d: %w", idx, err)
		}
	}

	// Clear the cache
	w.files = make(map[int]*destFile)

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
