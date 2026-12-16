package sender

import (
	"os"
	"testing"
)

// Senders with --digest and no StateDir save source hash state under the
// user cache directory; keep tests out of the real one.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "fetchy-sender-cache-")
	if err == nil {
		_ = os.Setenv("XDG_CACHE_HOME", dir)
		_ = os.Setenv("LocalAppData", dir)
	}
	code := m.Run()
	if dir != "" {
		_ = os.RemoveAll(dir)
	}
	os.Exit(code)
}
