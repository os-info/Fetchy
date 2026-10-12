package acquire

import (
	"runtime"
	"testing"
)

func TestVolumeLetter(t *testing.T) {
	if got := volumeLetter(`C:\Windows\SYSTEM`); got != `C:` {
		t.Fatalf("got %q", got)
	}
	if got := volumeLetter(`d:\foo`); got != `D:` {
		t.Fatalf("got %q", got)
	}
	if got := volumeLetter(`/etc/passwd`); got != "" {
		t.Fatalf("unix path should have no volume, got %q", got)
	}
}

func TestUniqueVolumeLetters(t *testing.T) {
	arts := []TriageArtifact{
		{SourcePath: `C:\Windows\System32\config\SAM`},
		{SourcePath: `C:\Windows\Prefetch\A.pf`},
		{SourcePath: `D:\Users\x\NTUSER.DAT`},
		{SourcePath: `/etc/passwd`},
	}
	got := uniqueVolumeLetters(arts)
	if len(got) != 2 || got[0] != `C:` || got[1] != `D:` {
		t.Fatalf("got %v", got)
	}
}

func TestPrepareTriageReads_NoVSSOffWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("VSS remap is exercised on Windows; this asserts the no-op elsewhere")
	}
	in := []TriageArtifact{{Name: "p", SourcePath: "/etc/hostname"}}
	out, cleanup, err := PrepareTriageReads(in)
	if err != nil {
		t.Fatal(err)
	}
	cleanup()
	if len(out) != 1 || out[0].ReadPath != "" {
		t.Fatalf("non-Windows must not remap: %+v", out)
	}
}
