package acquire

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemapReadPathForShadow(t *testing.T) {
	shadow := `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1`
	got, ok := RemapReadPathForShadow(`C:\Windows\System32\config\SAM`, `C:`, shadow)
	if !ok {
		t.Fatal("expected remap")
	}
	want := shadow + `\Windows\System32\config\SAM`
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}

	if _, ok := RemapReadPathForShadow(`D:\secret`, `C:`, shadow); ok {
		t.Fatal("must not remap a different volume")
	}
	if _, ok := RemapReadPathForShadow(`relative\path`, `C:`, shadow); ok {
		t.Fatal("must not remap a relative path")
	}
	got, ok = RemapReadPathForShadow(`c:\Windows\SYSTEM32\config\SAM`, `C:`, shadow)
	if !ok || !strings.HasSuffix(got, `\Windows\SYSTEM32\config\SAM`) {
		t.Fatalf("case-insensitive volume failed: %q", got)
	}

	if _, ok := RemapReadPathForShadow(`C:\Windows\..\..\secret`, `C:`, shadow); ok {
		t.Fatal("must refuse .. in the live path")
	}
	if _, ok := RemapReadPathForShadow(`C:\Windows\SYSTEM32\config\SAM`, `C:`, `C:\not-a-shadow`); ok {
		t.Fatal("must refuse a non-VSS shadow path")
	}
}

func TestCollectArtifacts_ReadPathArchivesAsSource(t *testing.T) {
	srcDir := t.TempDir()
	outDir := t.TempDir()
	live := filepath.Join(srcDir, "live.dat")
	shadow := filepath.Join(srcDir, "shadow.dat")
	if err := os.WriteFile(live, []byte("LOCKED"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shadow, []byte("FROM-VSS"), 0644); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(outDir, "triage.tar.gz")
	_, err := CollectArtifacts([]TriageArtifact{{
		Name:       "registry",
		SourcePath: live,
		ReadPath:   shadow,
	}}, out)
	if err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	hdr, err := tr.Next()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hdr.Name, "live.dat") {
		t.Fatalf("archive name %q should keep the live path, not the shadow", hdr.Name)
	}
	body, err := io.ReadAll(tr)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "FROM-VSS" {
		t.Fatalf("read %q, want shadow contents", body)
	}
}

func TestApplyShadowToArtifacts(t *testing.T) {
	shadow := `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2`
	in := []TriageArtifact{
		{Name: "sam", SourcePath: `C:\Windows\System32\config\SAM`},
		{Name: "other", SourcePath: `D:\other`},
	}
	got := ApplyShadowToArtifacts(in, `C:`, shadow)
	if got[0].SourcePath != in[0].SourcePath {
		t.Fatal("SourcePath must stay the live path")
	}
	if got[0].ReadPath != shadow+`\Windows\System32\config\SAM` {
		t.Fatalf("ReadPath = %q", got[0].ReadPath)
	}
	if got[1].ReadPath != "" {
		t.Fatalf("D: must stay unmapped, ReadPath=%q", got[1].ReadPath)
	}
}
