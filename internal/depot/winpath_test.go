package depot

import (
	"path/filepath"
	"testing"
)

// get requests name a depot path on the wire; a Windows getter may use '\'.
// SafeJoin reads '\' as a separator and refuses every rooted or traversal
// form on every OS.
func TestSafeJoin_WindowsSeparators(t *testing.T) {
	root := t.TempDir()
	ok := map[string]string{
		`win\tool.exe`:  "win/tool.exe",
		`win/sub\x.bin`: "win/sub/x.bin",
		`win\\x.bin`:    "win/x.bin",
		`.\win\x`:       "win/x",
	}
	for rel, want := range ok {
		got, err := SafeJoin(root, rel)
		if err != nil {
			t.Errorf("SafeJoin(%q) = %v", rel, err)
			continue
		}
		if got != filepath.Join(root, filepath.FromSlash(want)) {
			t.Errorf("SafeJoin(%q) = %q, want %q", rel, got, filepath.Join(root, filepath.FromSlash(want)))
		}
	}
	for _, rel := range []string{
		`..\x`, `win\..\..\x`, `win/..\..\x`, `\x`, `\\host\share\x`, `//host/share`,
		`\\?\C:\x`, `C:\x`, `C:/x`, `C:x`, `/etc/passwd`,
	} {
		if got, err := SafeJoin(root, rel); err == nil {
			t.Errorf("SafeJoin(%q) = %q, want error", rel, got)
		}
	}
}
