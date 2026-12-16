//go:build unix

package state

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestJournal_LockedByAnotherProcess(t *testing.T) {
	dir := t.TempDir()
	j := newTestJournal(t, dir, 10)
	_ = j.Close()
	// Another open file description with a lock stands in for another process.
	f, err := os.OpenFile(JournalPath(dir, "rk"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Skipf("flock unsupported here: %v", err)
	}
	_, _, err = OpenJournal(dir, "rk", 10, 4<<20, NewBitfield(10), make([][32]byte, 10))
	if !errors.Is(err, ErrJournalLocked) {
		t.Fatalf("err = %v, want ErrJournalLocked", err)
	}
}
