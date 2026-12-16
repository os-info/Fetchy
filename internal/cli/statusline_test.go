package cli

import (
	"bytes"
	"testing"
)

// The sender hands over text it already formatted. A percent sign in it
// must reach the terminal as it is.
func TestStatusLinesKeepPercentSigns(t *testing.T) {
	msg := "Resume scan: 0.4 / 0.4 GB skipped (100.0%), 0.0 MB/s, ETA unknown"
	var b bytes.Buffer
	writeStatusLine(&b, msg)
	if got, want := b.String(), "\r\x1b[K"+msg+"\n"; got != want {
		t.Fatalf("status line %q, want %q", got, want)
	}
	b.Reset()
	writeTickLine(&b, msg)
	if got, want := b.String(), "\r\x1b[K"+msg; got != want {
		t.Fatalf("tick line %q, want %q", got, want)
	}
}
