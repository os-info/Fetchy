package receiver

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/state"
)

// A verified piece's hash is saved with the resume state.
func TestHandleHash_SavesVerifiedHash(t *testing.T) {
	_, s, _ := digestSession(t, nil, 1)
	s.have.Clear(0)
	s.writer = NewChunkWriter(s.outDir, s.m)
	s.commit.w = s.writer
	sum := sha256.Sum256([]byte("12345678"))
	if err := s.handleHash(sniFramer{}, protocol.EncodeHash(0, sum)); err != nil {
		t.Fatal(err)
	}
	if err := s.commit.flush(); err != nil {
		t.Fatal(err)
	}
	got := make([][32]byte, 1)
	have := state.NewBitfield(1)
	j, _, err := state.OpenJournal(filepath.Join(s.outDir, ".fetchy-state"), s.m.ID, 1, 8, have, got)
	if err != nil || j == nil {
		t.Fatalf("open journal: %v", err)
	}
	defer func() { _ = j.Close() }()
	if !have.Has(0) || got[0] != sum {
		t.Fatalf("journaled hash %x (have %v), want %x", got[0], have.Has(0), sum)
	}
}

// A resume trusts the hashes verified earlier: it does not read the
// destination back, at restore or when the final manifest is written. The
// destination is changed behind the receiver's back to prove no read: the
// final manifest keeps the verified hash. (The whole-file digest at complete
// is what compares the destination bytes.) Before, every resumed piece was
// re-read at complete to rebuild its hash.
func TestResume_UsesSavedHashesWithoutReadingDest(t *testing.T) {
	dir := t.TempDir()
	content := []byte("12345678")
	if err := os.WriteFile(filepath.Join(dir, "f.bin"), content, 0o644); err != nil {
		t.Fatal(err)
	}
	m := manifest.NewManifest()
	m.AddFile(manifest.FileMeta{Path: "f.bin", Size: 8, Mode: 0o644, ModTime: time.Now(), PieceCount: 1})
	m.PieceSize, m.BlockSize, m.TotalPieces = 8, 8, 1
	store, err := state.NewStore(dir, state.ResumeKey(m), 1, 8)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	bf := state.NewBitfield(1)
	bf.Set(0)
	if err := store.SaveHash(0, sum); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(bf, state.Sidecar{ManifestID: store.ID(), PieceSize: 8, PieceCount: 1, DirtyFromPiece: 1}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f.bin"), []byte("XXXXXXXX"), 0o644); err != nil {
		t.Fatal(err)
	}

	r := &Receiver{}
	hashes := make([][32]byte, 1)
	if _, err := store.LoadHashes(hashes); err != nil {
		t.Fatal(err)
	}
	have, _, err := r.restoreHave(store, m, hashes, dir)
	if err != nil || !have.Has(0) {
		t.Fatalf("restore: have=%v err=%v", have, err)
	}
	fillHaveHashes(dir, m, have, hashes)
	if hashes[0] != sum {
		t.Fatalf("piece hash %x was re-read from dest; want the verified %x", hashes[0], sum)
	}
}

// A redial that lands inside the journal commit interval opens a new session
// while the old one holds a confirmed piece it has not journaled yet. The new
// session has to see that piece (and its hash), or the sender resends it.
func TestOpenResume_SeesPiecesPendingInLiveSession(t *testing.T) {
	old := commitInterval
	commitInterval = time.Hour // only an explicit flush commits
	t.Cleanup(func() { commitInterval = old })
	r, s, _ := redialSession(t, false, 1)
	live, err := state.CreateJournal(filepath.Join(s.outDir, ".fetchy-state"), s.m.ID, s.m.TotalPieces, s.m.PieceSize, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.writer = NewChunkWriter(s.outDir, s.m)
	s.commit = newPieceCommitter(s.writer, live, nil)
	t.Cleanup(func() { _ = s.commit.close() })
	sum := sha256.Sum256([]byte("12345678"))
	if err := s.handleHash(sniFramer{}, protocol.EncodeHash(0, sum)); err != nil {
		t.Fatal(err)
	}
	// No flush here: the piece is confirmed but still in the commit batch.
	store, err := state.NewStore(s.outDir, s.m.ID, s.m.TotalPieces, s.m.PieceSize)
	if err != nil {
		t.Fatal(err)
	}
	hashes := make([][32]byte, s.m.TotalPieces)
	j, have, err := r.openResume(store, s.m, hashes, s.outDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()
	if !have.Has(0) || hashes[0] != sum {
		t.Fatalf("redial session has piece 0 = %v, hash %x, want the pending piece and %x", have.Has(0), hashes[0], sum)
	}
}
