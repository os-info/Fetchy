package formats

import (
	"fmt"

	"github.com/os-info/Fetchy/internal/formats/aff4"
	"github.com/os-info/Fetchy/internal/formats/ewf"
)

// NewFormatWriter creates a FormatWriter for the given format string.
// Supported formats: "raw", "split", "e01"/"ewf", "aff4".
func NewFormatWriter(format, basePath string, segmentSize int64) (FormatWriter, error) {
	switch format {
	case "raw":
		return NewRawWriter(basePath)
	case "split":
		return NewSplitWriter(basePath, segmentSize)
	case "e01", "ewf":
		return ewf.NewWriter(basePath)
	case "aff4":
		return aff4.NewWriter(basePath)
	default:
		return nil, fmt.Errorf("unsupported format: %s (valid: raw, split, e01, aff4)", format)
	}
}
