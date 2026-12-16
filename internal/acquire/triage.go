package acquire

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// TriageArtifact defines a forensic artifact to collect
type TriageArtifact struct {
	Name       string `json:"name"`
	SourcePath string `json:"source_path"`
	ReadPath   string `json:"read_path,omitempty"` // if set, bytes come from here (VSS); archive name stays SourcePath
	Category   string `json:"category,omitempty"`  // e.g., "registry", "logs", "browser"
	IsGlob     bool   `json:"is_glob,omitempty"`   // true if SourcePath is a glob pattern
}

func (a TriageArtifact) readFrom() string {
	if a.ReadPath != "" {
		return a.ReadPath
	}
	return a.SourcePath
}

// TriageResult summarizes what was collected
type TriageResult struct {
	Collected      int      `json:"collected"`
	Skipped        int      `json:"skipped"`
	TotalBytes     int64    `json:"total_bytes"`
	OutputPath     string   `json:"output_path"`
	CollectedFiles []string `json:"collected_files"`
	SkippedFiles   []string `json:"skipped_files"`
	Errors         []string `json:"errors,omitempty"`
}

// CollectTriage snapshots locked Windows volumes when possible, then packs
// the platform artifact list into outputPath (gzip tar).
func CollectTriage(outputPath string) (*TriageResult, error) {
	arts, cleanup, err := PrepareTriageReads(GetTriageArtifacts())
	if err != nil {
		return nil, err
	}
	defer cleanup()
	return CollectArtifacts(arts, outputPath)
}

// CollectArtifacts gathers the specified artifacts into a gzipped tarball.
// Missing files are logged and skipped, not treated as errors.
func CollectArtifacts(artifacts []TriageArtifact, outputPath string) (res *TriageResult, err error) {
	// SECURITY: Triage tarballs contain forensic artifacts — restrict permissions (M8).
	f, err := os.OpenFile(outputPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return nil, fmt.Errorf("failed to create output: %w", err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)

	result := &TriageResult{OutputPath: outputPath}
	defer func() {
		// Close in order and surface a failed flush instead of returning
		// success with a truncated archive.
		if cerr := tw.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("triage: close tar: %w", cerr)
		}
		if cerr := gw.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("triage: close gzip: %w", cerr)
		}
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("triage: close output: %w", cerr)
		}
		if err != nil {
			res = nil
		}
	}()

	for _, artifact := range artifacts {
		var paths []string
		readRoot := artifact.readFrom()

		if artifact.IsGlob {
			matches, err := filepath.Glob(readRoot)
			if err != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("glob error for %s: %v", artifact.SourcePath, err))
				continue
			}
			paths = matches
		} else {
			paths = []string{readRoot}
		}

		for _, p := range paths {
			live := archiveNameFor(artifact, p)
			// SECURITY: Use Lstat to detect symlinks without following them (M6 — MEDIUM).
			info, err := os.Lstat(p)
			if err != nil {
				result.Skipped++
				result.SkippedFiles = append(result.SkippedFiles, live)
				continue
			}
			// SECURITY: Skip symlinks entirely to prevent symlink-based data exfiltration (M6).
			if info.Mode()&os.ModeSymlink != 0 {
				result.Skipped++
				result.Errors = append(result.Errors, fmt.Sprintf("skipped symlink: %s", live))
				continue
			}

			if info.IsDir() {
				// SECURITY: Use WalkDir and check for symlinks in directory walks (M6).
				filepath.WalkDir(p, func(walkPath string, d fs.DirEntry, walkErr error) error {
					if walkErr != nil {
						return nil
					}
					// Skip symlinks
					if d.Type()&os.ModeSymlink != 0 {
						return nil
					}
					// Skip non-regular files (devices, pipes, etc.)
					if !d.Type().IsRegular() {
						return nil
					}
					walkInfo, err := d.Info()
					if err != nil {
						return nil
					}
					liveFile := archiveNameFor(artifact, walkPath)
					if addErr := addFileToTarNamed(tw, walkPath, walkInfo, tarHeaderName(artifact, walkPath)); addErr != nil {
						result.Errors = append(result.Errors, fmt.Sprintf("failed to add %s: %v", liveFile, addErr))
						return nil
					}
					result.Collected++
					result.TotalBytes += walkInfo.Size()
					result.CollectedFiles = append(result.CollectedFiles, liveFile)
					return nil
				})
			} else {
				if !info.Mode().IsRegular() {
					result.Skipped++
					continue
				}
				if err := addFileToTarNamed(tw, p, info, tarHeaderName(artifact, p)); err != nil {
					result.Errors = append(result.Errors, fmt.Sprintf("failed to add %s: %v", live, err))
					continue
				}
				result.Collected++
				result.TotalBytes += info.Size()
				result.CollectedFiles = append(result.CollectedFiles, live)
			}
		}
	}

	return result, nil
}

// addFileToTar adds a single file to the tar archive.
// SECURITY: Uses relative paths (L8), bounded copy (M7), and skips non-regular files.
func addFileToTar(tw *tar.Writer, filePath string, info os.FileInfo, prefix string, baseDir string) error {
	relPath, err := filepath.Rel(baseDir, filePath)
	if err != nil {
		relPath = filepath.Base(filePath)
	}
	return addFileToTarNamed(tw, filePath, info, filepath.ToSlash(filepath.Join(prefix, relPath)))
}

func addFileToTarNamed(tw *tar.Writer, readPath string, info os.FileInfo, headerName string) error {
	// SECURITY: Only copy regular files — skip device files, pipes, etc. (M7 — MEDIUM).
	if !info.Mode().IsRegular() {
		return nil
	}

	header, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}
	header.Name = filepath.ToSlash(headerName)

	// Open before writing the header. A tar header promises Size bytes; if
	// the open then failed (e.g. /etc/shadow without root) the archive was
	// left short, every later entry failed, and the .tar.gz was truncated.
	f, err := os.Open(readPath)
	if err != nil {
		return err
	}
	defer f.Close()

	if err := tw.WriteHeader(header); err != nil {
		return err
	}

	// SECURITY: Bound io.Copy to declared file size to prevent read amplification (M7 — MEDIUM).
	n, err := io.CopyN(tw, f, info.Size())
	if err != nil && err != io.EOF {
		return fmt.Errorf("copy failed: %w", err)
	}
	if n < info.Size() {
		// A live file shrank between Lstat and read. Pad so the archive
		// stays valid, and report it.
		if _, perr := io.CopyN(tw, zeroReader{}, info.Size()-n); perr != nil {
			return fmt.Errorf("pad short file: %w", perr)
		}
		return fmt.Errorf("file shrank during copy: read %d of %d bytes (zero-padded)", n, info.Size())
	}
	return nil
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

func tarHeaderName(a TriageArtifact, readMatch string) string {
	live := archiveNameFor(a, readMatch)
	base := a.SourcePath
	if a.IsGlob {
		base = filepath.Dir(a.SourcePath)
	}
	rel, err := filepath.Rel(base, live)
	if err != nil || rel == "." || hasDotDot(rel) {
		rel = filepath.Base(live)
	}
	name := filepath.ToSlash(filepath.Join(a.Name, rel))
	if hasDotDot(name) || strings.HasPrefix(name, "/") {
		return filepath.ToSlash(filepath.Join(a.Name, filepath.Base(live)))
	}
	return name
}
