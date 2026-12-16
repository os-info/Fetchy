package receiver

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/state"
)

func TestWantsFinalVerify(t *testing.T) {
	s := &v2Session{r: &Receiver{}}
	if s.wantsFinalVerify([]byte{protocol.CompleteOK}) || !s.wantsFinalVerify([]byte{protocol.CompleteWantVerify}) {
		t.Fatal("complete payload")
	}
	s.r.config.DisableFinalVerify = true
	if s.wantsFinalVerify([]byte{protocol.CompleteWantVerify}) {
		t.Fatal("disabled receiver must not answer")
	}
}

// The stored result is only reused while the dest files are unchanged.
func TestCachedFinal_InvalidatedByDestChange(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.bin"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	have := state.NewBitfield(1)
	have.Set(0)
	s := &v2Session{
		r:      &Receiver{},
		outDir: dir,
		have:   have,
		hashes: make([][32]byte, 1),
		m: &manifest.Manifest{ID: "id-1", Created: time.Now(),
			Files: []manifest.FileMeta{{Path: "a.bin", Size: 4}}},
	}
	src := map[string]hash.FileDigest{"a.bin": {Path: "a.bin", Algos: map[string]string{"sha256": "11"}}}
	d := hash.FileDigest{Path: "a.bin", Algos: map[string]string{"sha256": "11"}}
	s.m.Files[0].DestDigest = &d
	fv := s.buildFinal(protocol.VerifyVerified, nil)
	s.storeFinal(fv, src)
	if got, ok := s.cachedFinal(src); !ok || !got.Cached || got.FinalHash != fv.FinalHash {
		t.Fatalf("cached=%v %+v", ok, got)
	}
	other := map[string]hash.FileDigest{"a.bin": {Path: "a.bin", Algos: map[string]string{"sha256": "22"}}}
	if _, ok := s.cachedFinal(other); ok {
		t.Fatal("different source digests must not reuse the result")
	}
	later := time.Now().Add(time.Hour)
	_ = os.Chtimes(filepath.Join(dir, "a.bin"), later, later)
	if _, ok := s.cachedFinal(src); ok {
		t.Fatal("changed dest must not reuse the result")
	}
	failed := s.buildFinal(protocol.VerifyFailed, os.ErrNotExist)
	if failed.Error == "" {
		t.Fatal("failed result needs its error")
	}
}
