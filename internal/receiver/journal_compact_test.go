package receiver

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/state"
)

// A session whose journal passes the compaction threshold rewrites it as a
// snapshot between batches; a crash afterwards resumes with every journaled
// piece and its hash, and the destination is not read back.
func TestJournal_CompactsDuringReceiveAndResumes(t *testing.T) {
	defer state.SetCompactMinSizeForTesting(512)()
	old := commitInterval
	commitInterval = 5 * time.Millisecond
	t.Cleanup(func() { commitInterval = old })

	const pieces = 96
	f := newJSFixture(t, 16<<10, pieces*16<<10)
	s := f.open(t)
	for p := uint32(0); p < pieces; p++ {
		f.deliver(t, s, p)
		if p%8 == 7 {
			if err := s.commit.flush(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.commit.flush(); err != nil {
		t.Fatal(err)
	}
	jpath := s.commit.j.Path()
	crash(s)

	info, err := os.Stat(jpath)
	if err != nil {
		t.Fatal(err)
	}
	// Uncompacted: 32 + 45 bytes per piece. A snapshot of one run plus at
	// most the last quarter's records is well under that.
	if uncompacted := int64(32 + 45*pieces); info.Size() >= uncompacted*9/10 {
		t.Fatalf("journal %d bytes, uncompacted would be %d: never compacted", info.Size(), uncompacted)
	}
	// Garble the dest so any read-back would drop pieces.
	if err := os.WriteFile(jpathDest(f), make([]byte, pieces*16<<10), 0o644); err != nil {
		t.Fatal(err)
	}
	s2 := f.open(t)
	defer func() { _ = closeSession(t, s2) }()
	if !s2.have.Full() {
		t.Fatalf("have after compacted resume = %d/%d", s2.have.Count(), pieces)
	}
	for p := 0; p < pieces; p++ {
		_, b := f.span(uint32(p))
		if s2.hashes[p] != sha256Sum(b) {
			t.Fatalf("piece %d hash not restored from the snapshot", p)
		}
	}
}

func jpathDest(f *jsFixture) string { return filepath.Join(f.dir, "f0.bin") }

func sha256Sum(b []byte) [32]byte { return sha256.Sum256(b) }
