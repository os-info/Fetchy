package formats

import (
	"errors"
	"path/filepath"
	"testing"
)

// --format e01 must be refused, not write an image no EWF reader can open.
func TestNewFormatWriter_E01Refused(t *testing.T) {
	for _, f := range []string{"e01", "ewf"} {
		w, err := NewFormatWriter(f, filepath.Join(t.TempDir(), "img"), 0)
		if !errors.Is(err, ErrE01Unsupported) || w != nil {
			t.Fatalf("%s: got (%v, %v), want ErrE01Unsupported", f, w, err)
		}
	}
}
