package receiver

import (
	"path/filepath"
	"testing"

	"github.com/os-info/Fetchy/internal/state"
)

// handleComplete journals every verified piece before it starts the final
// hash (and, with the completion ack, before any finalize lock and the
// final-verify ack): with commits slowed so nothing has been flushed yet,
// the journal must already claim every piece when the final hash begins.
func TestJournal_FlushedBeforeFinalHash(t *testing.T) {
	slowCommits(t)
	f := newJSFixture(t, 64<<10, 6*64<<10)
	s := f.open(t)
	f.deliver(t, s, 0, 1, 2, 3, 4, 5)
	ran := false
	beforeFinalHash = func(s *v2Session) {
		ran = true
		have := state.NewBitfield(f.m.TotalPieces)
		hashes := make([][32]byte, f.m.TotalPieces)
		store, err := state.NewStore(f.dir, state.ResumeKey(f.m), f.m.TotalPieces, f.m.PieceSize)
		if err != nil {
			t.Error(err)
			return
		}
		j, _, err := state.OpenJournal(filepath.Dir(store.JournalPath()), store.ID(), f.m.TotalPieces, f.m.PieceSize, have, hashes)
		if err != nil || j == nil {
			t.Errorf("open journal: %v", err)
			return
		}
		_ = j.Close()
		if !have.Full() {
			t.Errorf("final hash started with %d/%d pieces journaled", have.Count(), f.m.TotalPieces)
		}
	}
	t.Cleanup(func() { beforeFinalHash = nil })
	_ = s.handleComplete()
	_ = closeSession(t, s)
	if !ran {
		t.Fatal("final hash hook never ran")
	}
}
