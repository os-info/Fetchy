package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

func TestAcquire_RejectsUnknownProfile(t *testing.T) {
	err := runAcquireArgs(t, "acquire", "--profile", "nope", "--output", "x.raw")
	if err == nil || !strings.Contains(err.Error(), "invalid profile") {
		t.Fatalf("got %v", err)
	}
}

func TestAcquire_TriageDoesNotRequireDisk(t *testing.T) {
	err := runAcquireArgs(t, "acquire", "--profile", "triage")
	if err == nil || !strings.Contains(err.Error(), "--to") {
		t.Fatalf("want dest error, got %v", err)
	}
}

func TestAcquire_RejectsUnsafeCase(t *testing.T) {
	err := runAcquireArgs(t, "acquire", "--profile", "triage", "--output", "t.tar.gz", "--case", "../x")
	if err == nil || !strings.Contains(err.Error(), "invalid --case") {
		t.Fatalf("want invalid --case, got %v", err)
	}
}

func TestAcquire_FullDiskRequiresDisk(t *testing.T) {
	err := runAcquireArgs(t, "acquire", "--profile", "full-disk", "--output", "x.raw")
	if err == nil || !strings.Contains(err.Error(), "--disk") {
		t.Fatalf("want --disk error, got %v", err)
	}
}

func resetCmdFlags(fs *pflag.FlagSet) {
	fs.VisitAll(func(f *pflag.Flag) {
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	})
}

func runAcquireArgs(t *testing.T, args ...string) error {
	t.Helper()
	resetCmdFlags(RootCmd.PersistentFlags())
	resetCmdFlags(acquireCmd.Flags())
	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs(args)
	return RootCmd.Execute()
}
