package receiver

import (
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/manifest"
)

// destDigestSession writes n files of different sizes (one empty) and
// returns a session over them plus their true source digests.
func destDigestSession(t *testing.T, n int) (*v2Session, map[string]hash.FileDigest) {
	t.Helper()
	dir := t.TempDir()
	m := manifest.NewManifest()
	m.AddFile(manifest.FileMeta{Path: "sub", IsDir: true})
	sources := make(map[string]hash.FileDigest)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("sub/f%02d.bin", i)
		data := []byte(strings.Repeat(fmt.Sprintf("%d-", i), i*997))
		if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
		m.AddFile(manifest.FileMeta{Path: name, Size: int64(len(data))})
		s2 := sha256.Sum256(data)
		s3 := sha3.Sum256(data)
		sources[name] = hash.FileDigest{Path: name, Bytes: int64(len(data)), Algos: map[string]string{
			hash.AlgoSHA256: hex.EncodeToString(s2[:]), hash.AlgoSHA3_256: hex.EncodeToString(s3[:]),
		}}
	}
	r := &Receiver{}
	return &v2Session{r: r, m: m, outDir: dir}, sources
}

// Many files are hashed in parallel, but digests, compare, manifest and log
// lines stay in manifest order.
func TestApplyDestDigests_ManyFilesInOrder(t *testing.T) {
	s, sources := destDigestSession(t, 12)
	var logged, started []string
	var lastDone, lastTotal int64
	var labels = map[string]bool{}
	s.r.config.OnDigest = func(role string, d hash.FileDigest) { logged = append(logged, d.Path) }
	s.r.config.OnStatus = func(msg string) { started = append(started, msg) }
	s.r.config.OnHashProgress = func(done, total int64, label string) {
		lastDone, lastTotal = done, total
		labels[label] = true
	}
	if err := s.applyDestDigests(sources); err != nil {
		t.Fatal(err)
	}
	var want []string
	var total int64
	for _, f := range s.m.Files {
		if f.IsDir {
			if f.DestDigest != nil || f.SourceDigest != nil {
				t.Fatal("digest on a directory")
			}
			continue
		}
		want = append(want, f.Path)
		total += f.Size
		if f.DestDigest == nil || f.SourceDigest == nil {
			t.Fatalf("%s: digests not recorded", f.Path)
		}
		if err := hash.Compare(sources[f.Path], *f.DestDigest); err != nil {
			t.Fatalf("%s: %v", f.Path, err)
		}
		if f.DestDigest.Path != f.Path {
			t.Fatalf("dest digest path %q", f.DestDigest.Path)
		}
	}
	if strings.Join(logged, ",") != strings.Join(want, ",") {
		t.Fatalf("digest lines %v, want %v", logged, want)
	}
	if len(started) != len(want) {
		t.Fatalf("status lines %d, want %d", len(started), len(want))
	}
	if lastDone != total || lastTotal != total || !labels["hash dest 12 files"] || len(labels) != 1 {
		t.Fatalf("progress %d/%d (want %d) labels %v", lastDone, lastTotal, total, labels)
	}
}

func TestApplyDestDigests_MismatchNamesFile(t *testing.T) {
	s, sources := destDigestSession(t, 6)
	bad := sources["sub/f03.bin"]
	bad.Algos = map[string]string{hash.AlgoSHA256: strings.Repeat("0", 64)}
	sources["sub/f03.bin"] = bad
	var logged []string
	s.r.config.OnDigest = func(_ string, d hash.FileDigest) { logged = append(logged, d.Path) }
	err := s.applyDestDigests(sources)
	if err == nil || !strings.Contains(err.Error(), "sub/f03.bin") || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("err %v", err)
	}
	// Every file is hashed before the mismatch fails the transfer, so
	// the five matching files are all logged, in manifest order.
	if strings.Join(logged, ",") != "sub/f00.bin,sub/f01.bin,sub/f02.bin,sub/f04.bin,sub/f05.bin" {
		t.Fatalf("logged %v; want every matching file", logged)
	}
}

func TestApplyDestDigests_MissingFileNamesFile(t *testing.T) {
	s, sources := destDigestSession(t, 6)
	if err := os.Remove(filepath.Join(s.outDir, "sub/f04.bin")); err != nil {
		t.Fatal(err)
	}
	err := s.applyDestDigests(sources)
	if err == nil || !strings.Contains(err.Error(), "digest dest sub/f04.bin") {
		t.Fatalf("err %v", err)
	}
}

func TestApplyDestDigests_OneFileKeepsLabel(t *testing.T) {
	s, sources := destDigestSession(t, 2)
	delete(sources, "sub/f00.bin")
	var label string
	s.r.config.OnHashProgress = func(_, _ int64, l string) { label = l }
	if err := s.applyDestDigests(sources); err != nil {
		t.Fatal(err)
	}
	if label != "hash dest sub/f01.bin" {
		t.Fatalf("label %q", label)
	}
}
