package receiver

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/state"
)

// redialSession is a one-piece mux session registered with a receiver that
// has controls control sessions up. full says whether the piece is had.
// completed counts OnComplete calls.
func redialSession(t *testing.T, full bool, controls int) (*Receiver, *v2Session, *atomic.Int32) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f.bin"), []byte("12345678"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := manifest.NewManifest()
	m.AddFile(manifest.FileMeta{Path: "f.bin", Size: 8, Mode: 0o644, ModTime: time.Now(), PieceCount: 1})
	m.PieceSize, m.BlockSize, m.TotalPieces = 8, 8, 1
	var completed atomic.Int32
	r := &Receiver{mux: true, controls: controls}
	r.config.OnComplete = func(string, int64) { completed.Add(1) }
	have := state.NewBitfield(1)
	if full {
		have.Set(0)
	}
	s := &v2Session{r: r, m: m, outDir: dir, have: have, hashes: make([][32]byte, 1), done: make(chan struct{}), maxConns: 4}
	r.registerSession(s.sid, s)
	return r, s, &completed
}

func isFinished(s *v2Session) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.finished
}

// A session with every piece whose data connection died while the control
// session is up stays open for the sender's redial: the redial is how the
// sender, which may not have seen the last haves, delivers digests and
// complete. Before, the session was finalized and unregistered at once and
// the redial was answered "join session mismatch".
func TestAddLive_FullSessionWaitsForRedial(t *testing.T) {
	r, s, completed := redialSession(t, true, 1)
	s.addLive(+1)
	s.addLive(-1)
	if isFinished(s) {
		t.Fatal("a complete session with control up was finalized before the redial")
	}
	if r.lookupSession(s.sid) == nil {
		t.Fatal("session unregistered: a redial would get join session mismatch")
	}
	if completed.Load() != 0 {
		t.Fatalf("OnComplete ran before the sender's complete (%d)", completed.Load())
	}
	// A redial joins and sends complete: the session completes once.
	s.addLive(+1)
	if s.idleTimer != nil {
		t.Fatal("redial did not cancel the grace timer")
	}
	if err := s.handleComplete(); err != nil {
		t.Fatal(err)
	}
	s.finish(nil)
	s.addLive(-1)
	if completed.Load() != 1 {
		t.Fatalf("OnComplete calls = %d, want 1", completed.Load())
	}
}

// With no redial, the grace ends and the complete session is finalized.
func TestAddLive_FullSessionSettlesAfterGrace(t *testing.T) {
	old := pathfindIdleGrace
	pathfindIdleGrace = 40 * time.Millisecond
	t.Cleanup(func() { pathfindIdleGrace = old })

	_, s, completed := redialSession(t, true, 1)
	s.addLive(+1)
	s.addLive(-1)
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		t.Fatal("complete session never settled")
	}
	if s.result != nil || completed.Load() != 1 {
		t.Fatalf("result=%v completed=%d, want nil and 1", s.result, completed.Load())
	}
}

// Losing the last control session means nobody can redial: a complete
// session without a connection is finalized now, not after the grace.
func TestNoteControl_FullSessionFinalizesWithoutGrace(t *testing.T) {
	r, s, completed := redialSession(t, true, 1)
	s.addLive(+1)
	s.addLive(-1)
	if isFinished(s) {
		t.Fatal("finished too early")
	}
	r.noteControl(-1)
	if !isFinished(s) || s.result != nil || completed.Load() != 1 {
		t.Fatalf("finished=%v result=%v completed=%d", isFinished(s), s.result, completed.Load())
	}
}

// A complete session that still has a live connection is left alone when
// control is lost: that connection will send complete.
func TestNoteControl_FullSessionWithLiveConnKeepsGoing(t *testing.T) {
	r, s, _ := redialSession(t, true, 1)
	s.addLive(+1)
	r.noteControl(-1)
	if isFinished(s) {
		t.Fatal("session with a live connection was finalized on control loss")
	}
}

// With no control session at all the sender cannot redial: complete sessions
// finalize at once, incomplete ones fail as before.
func TestAddLive_NoControl(t *testing.T) {
	_, full, completed := redialSession(t, true, 0)
	full.addLive(+1)
	full.addLive(-1)
	if !isFinished(full) || full.result != nil || completed.Load() != 1 {
		t.Fatalf("full: finished=%v result=%v completed=%d", isFinished(full), full.result, completed.Load())
	}
	_, part, _ := redialSession(t, false, 0)
	part.addLive(+1)
	part.addLive(-1)
	if !isFinished(part) || part.result == nil || !strings.Contains(part.result.Error(), "sender gone") {
		t.Fatalf("incomplete: finished=%v result=%v", isFinished(part), part.result)
	}
}

// An incomplete session keeps its earlier behavior: it waits for a redial
// while control is up and fails when the grace ends.
func TestAddLive_IncompleteSessionUnchanged(t *testing.T) {
	old := pathfindIdleGrace
	pathfindIdleGrace = 40 * time.Millisecond
	t.Cleanup(func() { pathfindIdleGrace = old })

	_, s, _ := redialSession(t, false, 1)
	s.addLive(+1)
	s.addLive(-1)
	if isFinished(s) {
		t.Fatal("incomplete session finished before the grace")
	}
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		t.Fatal("incomplete session never gave up")
	}
	if s.result == nil || !strings.Contains(s.result.Error(), "sender gone") {
		t.Fatalf("result = %v", s.result)
	}
}
