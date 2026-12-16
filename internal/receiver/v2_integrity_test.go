package receiver

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/state"
)

// digestSession is a complete one-file mux session. algos are the digests
// the sender announced in the manifest (nil: an older sender, or no --digest).
func digestSession(t *testing.T, algos []string, controls int) (*Receiver, *v2Session, *atomic.Int32) {
	t.Helper()
	r, s, completed := redialSession(t, true, controls)
	s.m.DigestAlgos = algos
	var seed []state.JournalRecord
	if s.have.Has(0) {
		seed = append(seed, state.JournalRecord{Type: state.RecordPiece, Piece: 0, Sum: sha256.Sum256([]byte("12345678"))})
	}
	j, err := state.CreateJournal(filepath.Join(s.outDir, ".fetchy-state"), s.m.ID, s.m.TotalPieces, s.m.PieceSize, seed)
	if err != nil {
		t.Fatal(err)
	}
	s.commit = newPieceCommitter(s.writer, j, nil)
	t.Cleanup(func() { _ = s.commit.close() })
	return r, s, completed
}

func finalManifestExists(s *v2Session) bool {
	_, err := os.Stat(filepath.Join(s.outDir, ".fetchy-state", s.m.ID+".manifest.json"))
	return err == nil
}

// srcDigest is the true sha256 of the 8-byte file redialSession writes.
func srcDigest(path string) hash.FileDigest {
	sum := sha256.Sum256([]byte("12345678"))
	return hash.FileDigest{Path: path, Bytes: 8, Algos: map[string]string{hash.AlgoSHA256: hex.EncodeToString(sum[:])}}
}

// A transfer whose sender announced digests must not be finalized without
// them: the files are complete but unverified against the source.
func TestHandleComplete_RefusesWithoutAnnouncedDigests(t *testing.T) {
	_, s, completed := digestSession(t, []string{hash.AlgoSHA256}, 1)
	err := s.handleComplete()
	if err == nil || !strings.Contains(err.Error(), "unverified") || !strings.Contains(err.Error(), "f.bin") {
		t.Fatalf("handleComplete = %v, want unverified error naming f.bin", err)
	}
	if finalManifestExists(s) {
		t.Fatal("final manifest written for an unverified transfer")
	}
	s.finish(err)
	if completed.Load() != 0 {
		t.Fatal("OnComplete ran for an unverified transfer")
	}
}

func TestHandleComplete_FinalizesWithAnnouncedDigests(t *testing.T) {
	_, s, _ := digestSession(t, []string{hash.AlgoSHA256}, 1)
	if err := s.handleDigest(mustEncode(t, srcDigest("f.bin"))); err != nil {
		t.Fatal(err)
	}
	if err := s.handleComplete(); err != nil {
		t.Fatalf("handleComplete with the digest = %v", err)
	}
	if !finalManifestExists(s) {
		t.Fatal("final manifest not written")
	}
}

func TestHandleComplete_DigestMissingAnnouncedAlgo(t *testing.T) {
	_, s, _ := digestSession(t, []string{hash.AlgoSHA256, "sha3-256"}, 1)
	if err := s.handleDigest(mustEncode(t, srcDigest("f.bin"))); err != nil {
		t.Fatal(err)
	}
	if err := s.handleComplete(); err == nil || !strings.Contains(err.Error(), "unverified") {
		t.Fatalf("a digest lacking an announced algorithm was accepted: %v", err)
	}
}

// A dest-only digest has no source value. From a sender that announced
// digests it is absent: the sender continues its source hash across resumes
// (saved hash state), so it never needs to send one. #34 accepted it, and a
// resumed transfer finalized without any source comparison.
func TestHandleComplete_DestOnlyDigestIsUnverifiedWhenAnnounced(t *testing.T) {
	_, s, completed := digestSession(t, []string{hash.AlgoSHA256}, 1)
	d := hash.FileDigest{Path: "f.bin", DestOnly: true, Algos: map[string]string{hash.AlgoSHA256: ""}}
	if err := s.handleDigest(mustEncode(t, d)); err != nil {
		t.Fatal(err)
	}
	err := s.handleComplete()
	if err == nil || !strings.Contains(err.Error(), "unverified") {
		t.Fatalf("handleComplete with a dest-only digest = %v, want unverified", err)
	}
	if finalManifestExists(s) || completed.Load() != 0 {
		t.Fatal("finalized on a dest-only digest")
	}
}

// An older sender (no announcement) that resumes with a dest-only digest is
// unchanged: the receiver hashes dest and finalizes.
func TestHandleComplete_DestOnlyDigestFromOlderSender(t *testing.T) {
	_, s, _ := digestSession(t, nil, 1)
	d := hash.FileDigest{Path: "f.bin", DestOnly: true, Algos: map[string]string{hash.AlgoSHA256: ""}}
	if err := s.handleDigest(mustEncode(t, d)); err != nil {
		t.Fatal(err)
	}
	if err := s.handleComplete(); err != nil {
		t.Fatalf("handleComplete = %v", err)
	}
}

// No announcement (older sender, or no --digest): nothing to require.
func TestHandleComplete_NoAnnouncementNoRequirement(t *testing.T) {
	_, s, _ := digestSession(t, nil, 1)
	if err := s.handleComplete(); err != nil {
		t.Fatalf("handleComplete = %v", err)
	}
}

func TestMissingDigests_SkipsEmptyFilesAndDirs(t *testing.T) {
	_, s, _ := digestSession(t, []string{hash.AlgoSHA256}, 1)
	s.m.Files = append(s.m.Files,
		manifest.FileMeta{Path: "empty", Size: 0},
		manifest.FileMeta{Path: "dir", IsDir: true},
	)
	got := s.missingDigests()
	if len(got) != 1 || got[0] != "f.bin" {
		t.Fatalf("missingDigests = %v, want [f.bin]", got)
	}
}

// The grace ends with every piece in but the digests never delivered: the
// session fails as unverified instead of finalizing silently (it did).
func TestSettle_GraceExpiryWithoutDigestsFails(t *testing.T) {
	old := pathfindIdleGrace
	pathfindIdleGrace = 40 * time.Millisecond
	t.Cleanup(func() { pathfindIdleGrace = old })

	_, s, completed := digestSession(t, []string{hash.AlgoSHA256}, 1)
	s.addLive(+1)
	s.addLive(-1)
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		t.Fatal("session never settled")
	}
	if s.result == nil || !strings.Contains(s.result.Error(), "unverified") {
		t.Fatalf("result = %v, want unverified", s.result)
	}
	if completed.Load() != 0 || finalManifestExists(s) {
		t.Fatalf("finalized without digests: completed=%d manifest=%v", completed.Load(), finalManifestExists(s))
	}
}

// Control lost with every piece in but no digests: same.
func TestNoteControl_FullSessionWithoutDigestsFails(t *testing.T) {
	r, s, completed := digestSession(t, []string{hash.AlgoSHA256}, 1)
	s.addLive(+1)
	s.addLive(-1)
	r.noteControl(-1)
	if !isFinished(s) || s.result == nil || !strings.Contains(s.result.Error(), "unverified") || completed.Load() != 0 {
		t.Fatalf("finished=%v result=%v completed=%d", isFinished(s), s.result, completed.Load())
	}
}

// The unverified failure keeps the pieces and state, so the next send
// resumes (full bitfield) and delivers the digests.
func TestHandleComplete_UnverifiedKeepsResumeState(t *testing.T) {
	_, s, _ := digestSession(t, []string{hash.AlgoSHA256}, 1)
	if err := s.handleComplete(); err == nil {
		t.Fatal("want unverified")
	}
	have := state.NewBitfield(s.m.TotalPieces)
	j, _, err := state.OpenJournal(filepath.Join(s.outDir, ".fetchy-state"), s.m.ID, s.m.TotalPieces, s.m.PieceSize, have, make([][32]byte, s.m.TotalPieces))
	if err == nil {
		defer func() { _ = j.Close() }()
	}
	if err != nil || j == nil || !have.Full() {
		t.Fatalf("resume state after unverified failure: have=%v err=%v", have, err)
	}
}

// A complete that arrives after the session ended (cancelled) must not
// rewrite the manifest or finalize anything.
func TestHandleComplete_AfterSessionEndedTouchesNothing(t *testing.T) {
	_, s, completed := digestSession(t, nil, 1)
	s.finish(os.ErrClosed)
	if err := s.handleComplete(); err != errSessionEnded {
		t.Fatalf("handleComplete after finish = %v, want errSessionEnded", err)
	}
	if finalManifestExists(s) || len(s.m.Files[0].Pieces) != 0 || completed.Load() != 0 {
		t.Fatal("handleComplete touched an ended session")
	}
}

// receiveV2 returns, and its caller finalizes the chunk writer, when the
// context is cancelled. That used to run while serve was inside
// handleComplete: Finalize read the manifest that persistFinalManifest was
// rewriting (a data race under -race). awaitComplete orders them.
func TestFinalizeDoesNotRaceWithHandleComplete(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		_, s, _ := digestSession(t, nil, 1)
		w := NewChunkWriter(s.outDir, s.m)
		wg.Add(2)
		go func() { defer wg.Done(); _ = s.handleComplete() }() // serve, on a Complete frame
		go func() {                                             // receiveV2 unwinding on ctx.Done, then its caller
			defer wg.Done()
			s.finish(os.ErrClosed)
			s.awaitComplete()
			_ = w.Finalize()
		}()
		wg.Wait()
	}
}

func mustEncode(t *testing.T, d hash.FileDigest) []byte {
	t.Helper()
	raw, err := protocol.EncodeDigest(d)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// receiveV2 returns on done, and the process may exit right after: the
// completion callback (and the transfer log record before it) must have run
// by then. done used to close first, so a slow callback was cut off (and
// TestAddLive_FullSessionSettlesAfterGrace flaked).
func TestFinish_DoneClosesAfterCompletionCallback(t *testing.T) {
	r, s, _ := digestSession(t, nil, 1)
	var ran atomic.Bool
	r.config.OnComplete = func(string, int64) {
		time.Sleep(20 * time.Millisecond)
		ran.Store(true)
	}
	go s.finish(nil)
	<-s.done
	if !ran.Load() {
		t.Fatal("done closed before OnComplete finished")
	}
}
