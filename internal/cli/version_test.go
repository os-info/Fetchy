package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/os-info/Fetchy/pkg/version"
)

func TestVersionOutput(t *testing.T) {
	t.Setenv("FETCHY_LANG", "en")
	want := version.String() // "fetchy dev (unknown, built unknown)" without ldflags
	if !strings.HasPrefix(want, "fetchy ") || !strings.Contains(want, ", built ") {
		t.Fatalf("version.String() = %q", want)
	}
	// cobra keeps flag values between Execute calls (other tests pass --help).
	resetFlags := func() {
		_ = RootCmd.Flags().Set("help", "false")
		_ = versionCmd.Flags().Set("help", "false")
		_ = RootCmd.Flags().Set("version", "false")
	}
	for _, args := range [][]string{{"--lang", "en", "version"}, {"--lang", "en", "--version"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			resetFlags()
			t.Cleanup(resetFlags)
			buf := new(bytes.Buffer)
			RootCmd.SetOut(buf)
			RootCmd.SetErr(buf)
			RootCmd.SetArgs(args)
			if err := RootCmd.Execute(); err != nil {
				t.Fatalf("%v: %v\n%s", args, err, buf.String())
			}
			first := strings.SplitN(buf.String(), "\n", 2)[0]
			if first != want {
				t.Fatalf("%v first line = %q, want %q", args, first, want)
			}
		})
	}
}
