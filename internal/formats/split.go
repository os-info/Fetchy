package formats

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SplitWriter writes forensic image data split across multiple segment files.
type SplitWriter struct {
	basePath     string
	dir          string
	baseName     string
	segmentSize  int64
	currentFile  *os.File
	currentSeg   int
	segWritten   int64
	totalWritten int64
}

// NewSplitWriter creates a new split raw format writer.
// segmentSize is the maximum bytes per segment file. Default is 2GB.
func NewSplitWriter(basePath string, segmentSize int64) (*SplitWriter, error) {
	if segmentSize <= 0 {
		segmentSize = 2 * 1024 * 1024 * 1024 // 2GB default
	}
	w := &SplitWriter{
		basePath:    basePath,
		dir:         filepath.Dir(basePath),
		baseName:    filepath.Base(basePath),
		segmentSize: segmentSize,
	}
	if err := w.openNextSegment(); err != nil {
		return nil, err
	}
	return w, nil
}

func segmentName(base string, num int) string {
	ext := filepath.Ext(base)
	name := strings.TrimSuffix(base, ext)
	return fmt.Sprintf("%s.%03d", name, num)
}

func (w *SplitWriter) openNextSegment() error {
	if w.currentFile != nil {
		if err := w.currentFile.Close(); err != nil {
			return err
		}
	}
	w.currentSeg++
	w.segWritten = 0
	path := filepath.Join(w.dir, segmentName(w.baseName, w.currentSeg))
	// SECURITY: Forensic images contain sensitive data — restrict permissions (M8).
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("failed to create segment %d: %w", w.currentSeg, err)
	}
	w.currentFile = f
	return nil
}

func (w *SplitWriter) Write(p []byte) (int, error) {
	totalN := 0
	for len(p) > 0 {
		remaining := w.segmentSize - w.segWritten
		if remaining <= 0 {
			if err := w.openNextSegment(); err != nil {
				return totalN, err
			}
			remaining = w.segmentSize
		}

		toWrite := int64(len(p))
		if toWrite > remaining {
			toWrite = remaining
		}

		n, err := w.currentFile.Write(p[:toWrite])
		totalN += n
		w.segWritten += int64(n)
		w.totalWritten += int64(n)
		p = p[n:]

		if err != nil {
			return totalN, err
		}
	}
	return totalN, nil
}

// SetMetadata is a no-op for split raw format (no metadata support).
func (w *SplitWriter) SetMetadata(key, value string) {}

func (w *SplitWriter) Finalize() error {
	if w.currentFile != nil {
		if err := w.currentFile.Sync(); err != nil {
			w.currentFile.Close()
			return err
		}
		return w.currentFile.Close()
	}
	return nil
}

func (w *SplitWriter) BytesWritten() int64 {
	return w.totalWritten
}
