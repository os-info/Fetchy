package walker

import (
	"io/fs"
	"os"
	"path/filepath"

	"github.com/os-info/Fetchy/internal/chunk"
	"github.com/os-info/Fetchy/internal/manifest"
)

// SymlinkMode determines how symlinks are handled.
type SymlinkMode int

const (
	// SymlinkIgnore skips symlinks entirely.
	SymlinkIgnore SymlinkMode = iota
	// SymlinkFollow follows symlinks (treat as regular files/dirs).
	SymlinkFollow
	// SymlinkPreserve preserves symlinks (store target path).
	SymlinkPreserve
)

// Options configures the directory walker.
type Options struct {
	ChunkSize       int64       // Chunk size for manifest building
	SymlinkMode     SymlinkMode // How to handle symlinks
	ExcludePatterns []string    // Glob patterns to exclude (e.g., "*.tmp", ".git")
	IncludeHidden   bool        // Include hidden files (starting with .)
}

// DefaultOptions returns sensible defaults.
func DefaultOptions() Options {
	return Options{
		ChunkSize:       chunk.DefaultChunkSize,
		SymlinkMode:     SymlinkIgnore,
		ExcludePatterns: nil,
		IncludeHidden:   false,
	}
}

// Walker walks directories and builds manifests.
type Walker struct {
	opts    Options
	matcher *Matcher
}

// NewWalker creates a new Walker with the given options.
func NewWalker(opts Options) *Walker {
	return &Walker{
		opts:    opts,
		matcher: NewMatcher(opts.ExcludePatterns),
	}
}

// WalkFunc is called for each file/directory found.
type WalkFunc func(path string, info os.FileInfo, err error) error

// Walk walks a path (file or directory) and builds a manifest.
// For a single file, returns manifest with one file entry.
// For a directory, recursively walks and includes all matching files.
func (w *Walker) Walk(path string) (*manifest.Manifest, error) {
	m := manifest.NewManifest()
	m.ChunkSize = w.opts.ChunkSize

	// Get info about the root path
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}

	// Determine the base directory for relative paths
	var basePath string
	if info.IsDir() {
		basePath = path
	} else {
		basePath = filepath.Dir(path)
	}

	// Make basePath absolute for consistent relative path calculation
	absBasePath, err := filepath.Abs(basePath)
	if err != nil {
		return nil, err
	}

	if info.IsDir() {
		// Walk directory recursively
		err = w.walkDir(path, absBasePath, m)
	} else {
		// Single file
		err = w.processEntry(path, absBasePath, info, m)
	}

	if err != nil {
		return nil, err
	}

	return m, nil
}

// WalkWithCallback walks and calls fn for each entry (for custom processing).
func (w *Walker) WalkWithCallback(path string, fn WalkFunc) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fn(path, nil, err)
	}

	if !info.IsDir() {
		return fn(path, info, nil)
	}

	return w.walkDirWithCallback(path, fn)
}

// walkDir recursively walks a directory and adds entries to the manifest.
func (w *Walker) walkDir(dirPath string, basePath string, m *manifest.Manifest) error {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		// Return permission errors gracefully - skip the directory
		if os.IsPermission(err) {
			return nil
		}
		return err
	}

	for _, entry := range entries {
		entryPath := filepath.Join(dirPath, entry.Name())

		// Check exclusions
		relPath, err := filepath.Rel(basePath, entryPath)
		if err != nil {
			relPath = entryPath
		}

		if w.shouldExclude(relPath, entry.Name()) {
			continue
		}

		info, err := entry.Info()
		if err != nil {
			if os.IsPermission(err) {
				continue
			}
			return err
		}

		// Handle symlinks based on mode
		if entry.Type()&os.ModeSymlink != 0 {
			switch w.opts.SymlinkMode {
			case SymlinkIgnore:
				continue
			case SymlinkFollow:
				// Get the actual file info by following the symlink
				info, err = os.Stat(entryPath)
				if err != nil {
					if os.IsPermission(err) || os.IsNotExist(err) {
						continue
					}
					return err
				}
			case SymlinkPreserve:
				// Process as symlink (handled in processEntry)
			}
		}

		if err := w.processEntry(entryPath, basePath, info, m); err != nil {
			if os.IsPermission(err) {
				continue
			}
			return err
		}

		// Recurse into directories
		if info.IsDir() {
			if err := w.walkDir(entryPath, basePath, m); err != nil {
				return err
			}
		}
	}

	return nil
}

// walkDirWithCallback recursively walks a directory calling fn for each entry.
func (w *Walker) walkDirWithCallback(dirPath string, fn WalkFunc) error {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return fn(dirPath, nil, err)
	}

	for _, entry := range entries {
		entryPath := filepath.Join(dirPath, entry.Name())

		// Check exclusions
		if w.shouldExclude(entryPath, entry.Name()) {
			continue
		}

		info, err := entry.Info()
		if err != nil {
			if fnErr := fn(entryPath, nil, err); fnErr != nil {
				return fnErr
			}
			continue
		}

		// Handle symlinks based on mode
		if entry.Type()&os.ModeSymlink != 0 {
			switch w.opts.SymlinkMode {
			case SymlinkIgnore:
				continue
			case SymlinkFollow:
				info, err = os.Stat(entryPath)
				if err != nil {
					if fnErr := fn(entryPath, nil, err); fnErr != nil {
						return fnErr
					}
					continue
				}
			case SymlinkPreserve:
				// Keep the lstat info
			}
		}

		if err := fn(entryPath, info, nil); err != nil {
			if err == filepath.SkipDir {
				continue
			}
			return err
		}

		if info.IsDir() {
			if err := w.walkDirWithCallback(entryPath, fn); err != nil {
				return err
			}
		}
	}

	return nil
}

// shouldExclude checks if a path should be excluded based on patterns and hidden file rules.
func (w *Walker) shouldExclude(relPath string, name string) bool {
	// Check hidden files
	if !w.opts.IncludeHidden && len(name) > 0 && name[0] == '.' {
		return true
	}

	// Check against exclude patterns
	return w.matcher.Match(relPath)
}

// processEntry processes a single file or directory entry and adds it to the manifest.
func (w *Walker) processEntry(path string, basePath string, info os.FileInfo, m *manifest.Manifest) error {
	relPath, err := filepath.Rel(basePath, path)
	if err != nil {
		return err
	}

	// Use forward slashes for consistency across platforms
	relPath = filepath.ToSlash(relPath)

	meta, err := w.buildFileMeta(path, relPath, info)
	if err != nil {
		return err
	}

	m.AddFile(*meta)
	return nil
}

// buildFileMeta builds a FileMeta for the given file.
func (w *Walker) buildFileMeta(path string, relPath string, info os.FileInfo) (*manifest.FileMeta, error) {
	meta := &manifest.FileMeta{
		Path:    relPath,
		Size:    info.Size(),
		Mode:    uint32(info.Mode().Perm()),
		ModTime: info.ModTime(),
		IsDir:   info.IsDir(),
	}

	// Only compute chunks for regular files with content
	if !info.IsDir() && info.Mode().IsRegular() && info.Size() > 0 {
		chunks, err := w.computeChunks(path)
		if err != nil {
			return nil, err
		}
		meta.Chunks = chunks
	}

	return meta, nil
}

// computeChunks computes chunk metadata for a file.
func (w *Walker) computeChunks(path string) ([]manifest.ChunkMeta, error) {
	chunker, err := chunk.NewChunker(path, w.opts.ChunkSize)
	if err != nil {
		return nil, err
	}
	defer chunker.Close()

	var chunks []manifest.ChunkMeta
	for {
		info, _, err := chunker.Next()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			// Check for io.EOF
			if _, ok := err.(*fs.PathError); !ok && err.Error() == "EOF" {
				break
			}
			// io.EOF is not an error type, it's a sentinel value
			break
		}

		chunks = append(chunks, manifest.ChunkMeta{
			Index:  info.Index,
			Offset: info.Offset,
			Size:   info.Size,
			Hash:   info.Hash,
		})
	}

	return chunks, nil
}
