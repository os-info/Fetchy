package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/os-info/Fetchy/internal/relaytoken"
)

func TestTokengen_WritesLabeledFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lab-ams.token")
	tokengenLength = 32
	tokengenOutput = path
	tokengenHex = false
	if err := runTokengen(tokengenCmd, nil); err != nil {
		t.Fatal(err)
	}
	tok, err := relaytoken.ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if tok.ID != "lab-ams" || len(tok.Secret) != 32 {
		t.Fatalf("id=%q n=%d", tok.ID, len(tok.Secret))
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Fatalf("mode %o, want 0600", info.Mode().Perm())
	}
}
