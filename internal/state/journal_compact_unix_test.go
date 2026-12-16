//go:build unix

package state

import (
	"os"
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// A compaction killed (SIGKILL, like kill -9) after each of its steps:
// the journal reopens to exactly the state it had before, the temp file is
// gone, and appends and a later compaction work.
func TestJournalCompact_KilledAtEveryStep(t *testing.T) {
	if step := os.Getenv("FETCHY_COMPACT_KILL_AT"); step != "" {
		compactChild(step, os.Getenv("FETCHY_COMPACT_DIR"))
		return
	}
	const n = 3000
	for _, step := range []string{"segment", "written", "synced", "renamed", "done"} {
		dir := t.TempDir()
		j := newTestJournal(t, dir, n)
		writeMessyJournal(t, j, n, 3)
		_ = j.Close()
		wantHave, wantHashes, _ := snapshotOf(t, dir, n)

		cmd := exec.Command(os.Args[0], "-test.run=^TestJournalCompact_KilledAtEveryStep$", "-test.count=1")
		cmd.Env = append(os.Environ(), "FETCHY_COMPACT_KILL_AT="+step, "FETCHY_COMPACT_DIR="+dir)
		out, err := cmd.CombinedOutput()
		ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
		if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
			t.Fatalf("step %s: child was not killed (err %v): %s", step, err, out)
		}

		j, gotHave, gotHashes, rep := reopen(t, dir, n)
		if rep.TornBytes != 0 {
			t.Fatalf("step %s: %d torn bytes", step, rep.TornBytes)
		}
		sameState(t, "killed at "+step, wantHave, wantHashes, gotHave, gotHashes)
		if _, err := os.Stat(compactTempPath(JournalPath(dir, "rk"))); !os.IsNotExist(err) {
			t.Fatalf("step %s: temp file left after reopen: %v", step, err)
		}
		appendPieces(t, j, 3) // a gap in the messy journal
		if err := j.Compact(); err != nil {
			t.Fatalf("step %s: compact after reopen: %v", step, err)
		}
		_ = j.Close()
		h, s, _ := snapshotOf(t, dir, n)
		if !h.Has(3) || s[3] != sumOf(3) {
			t.Fatalf("step %s: append after recovery lost", step)
		}
		h.Clear(3)
		s[3] = [32]byte{}
		sameState(t, "recovered at "+step, wantHave, wantHashes, h, s)
	}
}

func compactChild(step, dir string) {
	const n = 3000
	compactSegment = 500 // several "segment" steps
	have := NewBitfield(n)
	j, _, err := OpenJournal(dir, "rk", n, 4<<20, have, make([][32]byte, n))
	if err != nil || j == nil {
		os.Exit(2)
	}
	compactHook = func(s string) {
		if s == step {
			_ = unix.Kill(os.Getpid(), unix.SIGKILL)
			select {}
		}
	}
	_ = j.Compact()
	os.Exit(3) // not reached when the step exists
}
