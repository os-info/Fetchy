package receiver

import (
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/protocol"
)

func TestV2Session_FinishNilCallsOnCompleteOnce(t *testing.T) {
	var n int
	var gotID string
	var gotTotal int64
	r := &Receiver{config: Config{
		OnComplete: func(id string, total int64) {
			n++
			gotID = id
			gotTotal = total
		},
	}}
	s := &v2Session{
		r:    r,
		m:    &manifest.Manifest{ID: "eb9db947-8d50-4399-ac0e-cefed3957de7", TotalSize: 262144000},
		done: make(chan struct{}),
	}
	s.finish(nil)
	s.finish(nil)
	if n != 1 {
		t.Fatalf("OnComplete calls = %d, want 1", n)
	}
	if gotID != s.m.ID || gotTotal != s.m.TotalSize {
		t.Fatalf("OnComplete(%q, %d)", gotID, gotTotal)
	}
}

func TestV2Session_FinishErrorSkipsOnComplete(t *testing.T) {
	var n int
	r := &Receiver{config: Config{
		OnComplete: func(string, int64) { n++ },
	}}
	s := &v2Session{r: r, m: &manifest.Manifest{ID: "x"}, done: make(chan struct{})}
	s.finish(errNoTransfer)
	if n != 0 {
		t.Fatalf("OnComplete on error, calls=%d", n)
	}
}

func digestPayload(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := protocol.EncodeDigest(hash.FileDigest{
		Path:  path,
		Algos: map[string]string{hash.AlgoSHA256: "00"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestHandleDigest_RejectsUnknownPath(t *testing.T) {
	s := &v2Session{m: &manifest.Manifest{
		ID: "d", Created: time.Now(),
		Files: []manifest.FileMeta{{Path: "a.txt", Size: 1}},
	}}
	if err := s.handleDigest(digestPayload(t, "nope")); err == nil {
		t.Fatal("unknown path must be rejected")
	}
	if err := s.handleDigest(digestPayload(t, "a.txt")); err != nil {
		t.Fatalf("known path: %v", err)
	}
	if err := s.handleDigest(digestPayload(t, "a.txt")); err != nil {
		t.Fatalf("update existing: %v", err)
	}
}

func TestHandleDigest_CapsAtFileCount(t *testing.T) {
	s := &v2Session{m: &manifest.Manifest{
		ID: "d", Created: time.Now(),
		Files: []manifest.FileMeta{
			{Path: "a.txt", Size: 1},
			{Path: "b.txt", Size: 1},
		},
	}}
	if err := s.handleDigest(digestPayload(t, "a.txt")); err != nil {
		t.Fatal(err)
	}
	s.sourceDigests["x"] = hash.FileDigest{}
	s.sourceDigests["y"] = hash.FileDigest{}
	if err := s.handleDigest(digestPayload(t, "b.txt")); err == nil {
		t.Fatal("digest map must be capped at len(Files)")
	}
}
