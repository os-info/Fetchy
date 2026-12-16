package formats

import (
	"errors"
	"fmt"

	"github.com/os-info/Fetchy/internal/formats/aff4"
)

// ErrE01Unsupported is returned for --format e01/ewf. The EWF writer in
// internal/formats/ewf never wrote the volume, table, or hash sections (and
// left out the 5 bytes after the EVF signature), so libewf, FTK, and EnCase
// could not open its output and the chunk index needed to rebuild the image
// was lost. Refuse until a complete writer is validated against ewfverify.
var ErrE01Unsupported = errors.New("format e01 is not supported yet: the E01 writer does not produce a readable EWF image; use raw, split, or aff4")

// NewFormatWriter creates a FormatWriter for the given format string.
// Supported formats: "raw", "split", "aff4". "e01"/"ewf" is refused
// (ErrE01Unsupported).
func NewFormatWriter(format, basePath string, segmentSize int64) (FormatWriter, error) {
	switch format {
	case "raw":
		return NewRawWriter(basePath)
	case "split":
		return NewSplitWriter(basePath, segmentSize)
	case "e01", "ewf":
		return nil, ErrE01Unsupported
	case "aff4":
		return aff4.NewWriter(basePath)
	default:
		return nil, fmt.Errorf("unsupported format: %s (valid: raw, split, aff4)", format)
	}
}
