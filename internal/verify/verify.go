// Package verify provides functionality for verifying files against a manifest.
package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/manifest"
)

// Status represents the verification status of a file.
type Status int

const (
	StatusOK Status = iota
	StatusMissing
	StatusSizeMismatch
	StatusHashMismatch
	StatusError
)

// String returns a human-readable status string.
func (s Status) String() string {
	switch s {
	case StatusOK:
		return "OK"
	case StatusMissing:
		return "Missing"
	case StatusSizeMismatch:
		return "Size mismatch"
	case StatusHashMismatch:
		return "Hash mismatch"
	case StatusError:
		return "Error"
	default:
		return "Unknown"
	}
}

// FileResult holds verification results for a single file.
type FileResult struct {
	Path           string
	Status         Status
	ExpectedSize   int64
	ActualSize     int64
	MismatchChunks []int // indices of chunks with hash mismatches
	Error          error
}

// Results holds complete verification results.
type Results struct {
	ManifestID   string
	TotalFiles   int
	FilesOK      int
	FilesMissing int
	FilesCorrupt int
	FilesError   int
	FileResults  []FileResult
	ExtraFiles   []string // files found but not in manifest
}

// ProgressCallback is called during verification with progress updates.
type ProgressCallback func(currentFile string, bytesVerified, totalBytes int64)

// Verifier verifies files against a manifest.
type Verifier struct {
	manifest  *manifest.Manifest
	basePath  string
	chunkSize int64
}

// NewVerifier creates a new Verifier for verifying files at basePath against the manifest.
func NewVerifier(m *manifest.Manifest, basePath string) *Verifier {
	chunkSize := m.ChunkSize
	if chunkSize <= 0 {
		chunkSize = 64 * 1024 * 1024 // 64MB default
	}
	return &Verifier{
		manifest:  m,
		basePath:  basePath,
		chunkSize: chunkSize,
	}
}

// Verify checks all files in the manifest and returns comprehensive results.
func (v *Verifier) Verify() (*Results, error) {
	return v.VerifyWithProgress(nil)
}

// VerifyWithProgress verifies all files with optional progress updates.
func (v *Verifier) VerifyWithProgress(cb ProgressCallback) (*Results, error) {
	results := &Results{
		ManifestID:  v.manifest.ID,
		TotalFiles:  len(v.manifest.Files),
		FileResults: make([]FileResult, 0, len(v.manifest.Files)),
	}

	// Build a map of expected files for detecting extra files
	expectedFiles := make(map[string]bool)
	for _, f := range v.manifest.Files {
		expectedFiles[filepath.ToSlash(f.Path)] = true
	}

	// Calculate total bytes for progress
	var totalBytes int64
	for _, f := range v.manifest.Files {
		if !f.IsDir {
			totalBytes += f.Size
		}
	}

	var bytesVerified int64

	// Verify each file in the manifest
	for i := range v.manifest.Files {
		result, err := v.VerifyFile(i)
		if err != nil {
			return nil, err
		}

		results.FileResults = append(results.FileResults, *result)

		switch result.Status {
		case StatusOK:
			results.FilesOK++
		case StatusMissing:
			results.FilesMissing++
		case StatusSizeMismatch, StatusHashMismatch:
			results.FilesCorrupt++
		case StatusError:
			results.FilesError++
		}

		// Update progress
		if cb != nil && !v.manifest.Files[i].IsDir {
			bytesVerified += v.manifest.Files[i].Size
			cb(result.Path, bytesVerified, totalBytes)
		}
	}

	// Find extra files (files on disk but not in manifest)
	extraFiles, err := v.findExtraFiles(expectedFiles)
	if err != nil {
		// Non-fatal error - we still return results
		results.ExtraFiles = nil
	} else {
		results.ExtraFiles = extraFiles
	}

	return results, nil
}

// VerifyFile checks a single file by its index in the manifest.
func (v *Verifier) VerifyFile(fileIndex int) (*FileResult, error) {
	if fileIndex < 0 || fileIndex >= len(v.manifest.Files) {
		return nil, errors.New("file index out of range")
	}

	fileMeta := v.manifest.Files[fileIndex]
	fullPath := filepath.Join(v.basePath, fileMeta.Path)

	result := &FileResult{
		Path:         fileMeta.Path,
		ExpectedSize: fileMeta.Size,
	}

	if err := destWithinRoot(v.basePath, fullPath); err != nil {
		result.Status = StatusError
		result.Error = err
		return result, nil
	}

	// Handle directories
	if fileMeta.IsDir {
		info, err := os.Stat(fullPath)
		if os.IsNotExist(err) {
			result.Status = StatusMissing
			return result, nil
		}
		if err != nil {
			result.Status = StatusError
			result.Error = err
			return result, nil
		}
		if !info.IsDir() {
			result.Status = StatusError
			result.Error = errors.New("expected directory but found file")
			return result, nil
		}
		result.Status = StatusOK
		return result, nil
	}

	// Check if file exists
	info, err := os.Stat(fullPath)
	if os.IsNotExist(err) {
		result.Status = StatusMissing
		return result, nil
	}
	if err != nil {
		result.Status = StatusError
		result.Error = err
		return result, nil
	}

	result.ActualSize = info.Size()

	// Check size
	if info.Size() != fileMeta.Size {
		result.Status = StatusSizeMismatch
		return result, nil
	}

	// Whole-file forensic digest (v2 --digest) takes precedence over v1 chunks.
	if fileMeta.DestDigest != nil || fileMeta.SourceDigest != nil {
		want := fileMeta.DestDigest
		if want == nil {
			want = fileMeta.SourceDigest
		}
		algos := make([]string, 0, len(want.Algos))
		for a := range want.Algos {
			algos = append(algos, a)
		}
		got, err := hash.HashFile(fullPath, algos)
		if err != nil {
			result.Status = StatusError
			result.Error = err
			return result, nil
		}
		if err := hash.Compare(*want, got); err != nil {
			result.Status = StatusHashMismatch
			result.Error = err
			return result, nil
		}
		result.Status = StatusOK
		return result, nil
	}

	if len(fileMeta.Chunks) == 0 {
		// Size-0 files have no pieces/chunks; size match is the check.
		// A non-empty file with no hashes is fail-open if we return OK (L-10).
		if fileMeta.Size == 0 {
			result.Status = StatusOK
			return result, nil
		}
		result.Status = StatusError
		result.Error = errors.New("verify: no chunks and no digest")
		return result, nil
	}

	// Verify chunk hashes
	mismatchChunks, err := v.verifyChunks(fullPath, fileMeta.Chunks)
	if err != nil {
		result.Status = StatusError
		result.Error = err
		return result, nil
	}

	if len(mismatchChunks) > 0 {
		result.Status = StatusHashMismatch
		result.MismatchChunks = mismatchChunks
		return result, nil
	}

	result.Status = StatusOK
	return result, nil
}

// verifyChunks verifies all chunks of a file and returns indices of mismatched chunks.
func (v *Verifier) verifyChunks(filePath string, chunks []manifest.ChunkMeta) ([]int, error) {
	if len(chunks) == 0 {
		return nil, nil
	}

	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var mismatches []int

	for _, chunk := range chunks {
		// Seek to chunk offset
		if _, err := file.Seek(chunk.Offset, io.SeekStart); err != nil {
			return nil, err
		}

		// Read chunk data
		data := make([]byte, chunk.Size)
		n, err := io.ReadFull(file, data)
		if err != nil && err != io.ErrUnexpectedEOF {
			return nil, err
		}
		data = data[:n]

		// Calculate hash
		hash := sha256.Sum256(data)
		hashStr := hex.EncodeToString(hash[:])

		// Compare hashes
		if hashStr != chunk.Hash {
			mismatches = append(mismatches, chunk.Index)
		}
	}

	return mismatches, nil
}

// findExtraFiles walks the basePath and finds files not in the manifest.
func (v *Verifier) findExtraFiles(expectedFiles map[string]bool) ([]string, error) {
	var extraFiles []string

	err := filepath.Walk(v.basePath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		// Get relative path
		relPath, err := filepath.Rel(v.basePath, path)
		if err != nil {
			return err
		}

		// Skip the base path itself
		if relPath == "." {
			return nil
		}

		// Use forward slashes for consistency with manifest
		relPath = filepath.ToSlash(relPath)

		// The receiver's own state (manifests, bitfields, custody log) is
		// not evidence and must not be reported as extra files.
		if info.IsDir() && relPath == ".fetchy-state" {
			return filepath.SkipDir
		}

		// Check if file is in manifest
		if !expectedFiles[relPath] {
			extraFiles = append(extraFiles, relPath)
		}

		return nil
	})

	if err != nil {
		return nil, err
	}

	return extraFiles, nil
}

// destWithinRoot rejects dest (or any symlink prefix of dest) that leaves root.
func destWithinRoot(root, dest string) error {
	root = filepath.Clean(root)
	dest = filepath.Clean(dest)
	if pathEscapes(root, dest) {
		return fmt.Errorf("path %s escapes verify directory", dest)
	}
	for cur := dest; ; {
		if info, err := os.Lstat(cur); err == nil && info.Mode()&os.ModeSymlink != 0 {
			resolved, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return fmt.Errorf("symlink at %s: %w", cur, err)
			}
			if pathEscapes(root, resolved) {
				return fmt.Errorf("symlink at %s escapes verify directory", cur)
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
