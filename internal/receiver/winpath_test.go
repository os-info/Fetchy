package receiver

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/state"
)

// Senders on Windows before the separator fix (and 1.4.5/1.4.6, whose
// manifest went through filepath.Clean on Windows) announce digests with the
// path exactly as their manifest had it: 'sub\f.bin'. The receiver normalizes
// the manifest to 'sub/f.bin' and must match the digest to it.
func TestHandleDigest_WindowsSeparators(t *testing.T) {
	m := manifest.NewManifest()
	m.AddFile(manifest.FileMeta{Path: `Jira\a.html`, Size: 1})
	m.AddFile(manifest.FileMeta{Path: `Artifactory\sub\b.bin`, Size: 1})
	m.AddFile(manifest.FileMeta{Path: `top.txt`, Size: 1})
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	accept := []struct{ wire, key string }{
		{`Jira\a.html`, "Jira/a.html"},
		{`Artifactory\sub\b.bin`, "Artifactory/sub/b.bin"},
		{`Artifactory/sub\b.bin`, "Artifactory/sub/b.bin"},
		{"top.txt", "top.txt"},
	}
	for _, tt := range accept {
		s := &v2Session{m: m}
		if err := s.handleDigest(digestPayload(t, tt.wire)); err != nil {
			t.Fatalf("handleDigest(%q) = %v", tt.wire, err)
		}
		d, ok := s.sourceDigests[tt.key]
		if !ok || len(s.sourceDigests) != 1 {
			t.Fatalf("handleDigest(%q): stored %v, want key %q", tt.wire, s.sourceDigests, tt.key)
		}
		if d.Path != tt.key {
			t.Fatalf("handleDigest(%q): digest path %q, want %q", tt.wire, d.Path, tt.key)
		}
	}
	// Dest-only digests (resume of a non-seekable source) take the same path.
	s := &v2Session{m: m}
	raw := mustEncode(t, hash.FileDigest{Path: `Jira\a.html`, Algos: map[string]string{hash.AlgoSHA256: ""}, DestOnly: true})
	if err := s.handleDigest(raw); err != nil {
		t.Fatalf("dest-only digest: %v", err)
	}
	if d, ok := s.sourceDigests["Jira/a.html"]; !ok || !d.DestOnly {
		t.Fatalf("dest-only digest stored as %v", s.sourceDigests)
	}

	// Normalizing must not let a digest name anything outside the manifest.
	for _, bad := range []string{
		`Jira\..\..\etc\passwd`, `..\Jira\a.html`, `\Jira\a.html`, `\\host\Jira\a.html`,
		`C:\Jira\a.html`, `Jira`, `Jira\a.html\..\..\x`, `Artifactory\sub`,
	} {
		s := &v2Session{m: m}
		if err := s.handleDigest(digestPayload(t, bad)); err == nil {
			t.Errorf("handleDigest(%q) accepted; stored %v", bad, s.sourceDigests)
		}
	}
}

// nestedDigestSession is digestSession with the file at sub/f.bin and the
// manifest path given as the sender put it on the wire.
func nestedDigestSession(t *testing.T, wirePath string) *v2Session {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "f.bin"), []byte("12345678"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := manifest.NewManifest()
	m.AddFile(manifest.FileMeta{Path: "sub", IsDir: true, Mode: uint32(os.ModeDir | 0o755), ModTime: time.Now()})
	m.AddFile(manifest.FileMeta{Path: wirePath, Size: 8, Mode: 0o644, ModTime: time.Now(), PieceCount: 1})
	m.PieceSize, m.BlockSize, m.TotalPieces = 8, 8, 1
	m.DigestAlgos = []string{hash.AlgoSHA256}
	// Validate refuses piece sizes this small; normalize the paths only.
	for i := range m.Files {
		m.Files[i].Path = manifest.NormalizeWirePath(m.Files[i].Path)
	}
	r := &Receiver{mux: true, controls: 1}
	have := state.NewBitfield(1)
	have.Set(0)
	s := &v2Session{r: r, m: m, outDir: dir, have: have, hashes: make([][32]byte, 1), done: make(chan struct{}), maxConns: 4}
	r.registerSession(s.sid, s)
	seed := []state.JournalRecord{{Type: state.RecordPiece, Piece: 0, Sum: sha256.Sum256([]byte("12345678"))}}
	j, err := state.CreateJournal(filepath.Join(dir, ".fetchy-state"), m.ID, 1, 8, seed)
	if err != nil {
		t.Fatal(err)
	}
	s.commit = newPieceCommitter(s.writer, j, nil)
	t.Cleanup(func() { _ = s.commit.close() })
	return s
}

// The final hash is what a sender with final-verify (1.4.5+) compares
// against its own DigestSetHash over the digests it sent. A 1.4.5/1.4.6
// Windows sender sent 'sub\f.bin', so the receiver must hash under that
// label; a current sender sends 'sub/f.bin' and must see the same hash as
// before.
func TestHandleComplete_FinalHashUsesSenderDigestPaths(t *testing.T) {
	for _, wire := range []string{`sub\f.bin`, "sub/f.bin"} {
		t.Run(wire, func(t *testing.T) {
			s := nestedDigestSession(t, wire)
			sent := srcDigest(wire)
			if err := s.handleDigest(mustEncode(t, sent)); err != nil {
				t.Fatalf("handleDigest: %v", err)
			}
			if err := s.handleComplete(); err != nil {
				t.Fatalf("handleComplete: %v", err)
			}
			fv := s.final
			if fv == nil || fv.Result != protocol.VerifyVerified {
				t.Fatalf("final = %+v", fv)
			}
			want, _ := protocol.DigestSetHash([]hash.FileDigest{sent})
			if fv.FinalHash != want || fv.FinalHashKind != protocol.FinalHashDigests {
				t.Fatalf("final hash %s (%s), sender expects %s", fv.FinalHash, fv.FinalHashKind, want)
			}
			// What the receiver reports and records is the normalized path.
			for _, f := range fv.Files {
				if strings.Contains(f.Path, `\`) {
					t.Fatalf("final verify file %q has a backslash", f.Path)
				}
			}
			if s.m.Files[1].SourceDigest == nil || s.m.Files[1].SourceDigest.Path != "sub/f.bin" {
				t.Fatalf("source digest on the manifest = %+v", s.m.Files[1].SourceDigest)
			}
			// A redial asking again gets the stored result with the same hash.
			s.mu.Lock()
			sources := make(map[string]hash.FileDigest, len(s.sourceDigests))
			for k, v := range s.sourceDigests {
				sources[k] = v
			}
			s.mu.Unlock()
			cached, ok := s.cachedFinal(sources)
			if !ok || cached.FinalHash != want {
				t.Fatalf("cached final = %v %+v, want hash %s", ok, cached, want)
			}
		})
	}
}

// A stored result from one sender must not answer a different sender whose
// digest labels differ (a final hash under the other labels would read as a
// mismatch to it): the receiver hashes again.
func TestCachedFinal_RelabelsForCurrentSender(t *testing.T) {
	s := nestedDigestSession(t, `sub\f.bin`)
	if err := s.handleDigest(mustEncode(t, srcDigest(`sub\f.bin`))); err != nil {
		t.Fatal(err)
	}
	if err := s.handleComplete(); err != nil {
		t.Fatal(err)
	}
	// Same receiver, same dest, a current sender: '/' labels.
	s2 := &v2Session{r: s.r, m: s.m, outDir: s.outDir, have: s.have, hashes: s.hashes, done: make(chan struct{}), maxConns: 4}
	sent := srcDigest("sub/f.bin")
	if err := s2.handleDigest(mustEncode(t, sent)); err != nil {
		t.Fatal(err)
	}
	s2.mu.Lock()
	sources := map[string]hash.FileDigest{"sub/f.bin": s2.sourceDigests["sub/f.bin"]}
	s2.mu.Unlock()
	want, _ := protocol.DigestSetHash([]hash.FileDigest{sent})
	fv, ok := s2.cachedFinal(sources)
	if !ok {
		t.Fatal("same sources and dest: the stored result must be reused")
	}
	if fv.FinalHash != want {
		t.Fatalf("cached final hash %s under the old sender's labels, current sender expects %s", fv.FinalHash, want)
	}
	// And the other way round: the old sender asking again after the
	// current one still gets its own labels.
	old, _ := protocol.DigestSetHash([]hash.FileDigest{srcDigest(`sub\f.bin`)})
	if fv, ok := s.cachedFinal(sources); !ok || fv.FinalHash != old {
		t.Fatalf("old sender cached final = %v %+v, want hash %s", ok, fv, old)
	}
}
