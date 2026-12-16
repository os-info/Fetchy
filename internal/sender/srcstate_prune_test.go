package sender

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
)

func touch(t *testing.T, dir, name string, age time.Duration, now time.Time) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
		t.Fatal(err)
	}
}

func exists(dir, name string) bool {
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
}

func TestPruneSourceState_RemovesOnlyStaleKeys(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	const day = 24 * time.Hour
	touch(t, dir, "old.json", 40*day, now)
	touch(t, dir, "old.pieces", 31*day, now)
	touch(t, dir, "fresh.json", 2*day, now)
	touch(t, dir, "fresh.pieces", 2*day, now)
	// A key is judged by its newer file: this state is still in use.
	touch(t, dir, "mixed.json", 45*day, now)
	touch(t, dir, "mixed.pieces", 1*day, now)
	touch(t, dir, ".src-123.tmp", 35*day, now)
	touch(t, dir, ".src-456.tmp", 1*day, now)
	touch(t, dir, "notes.txt", 400*day, now) // not ours
	if err := os.Mkdir(filepath.Join(dir, "sub.json"), 0o700); err != nil {
		t.Fatal(err)
	}

	pruneSourceState(dir, 30*day, now)

	for _, gone := range []string{"old.json", "old.pieces", ".src-123.tmp"} {
		if exists(dir, gone) {
			t.Errorf("%s not pruned", gone)
		}
	}
	for _, kept := range []string{"fresh.json", "fresh.pieces", "mixed.json", "mixed.pieces", ".src-456.tmp", "notes.txt", "sub.json"} {
		if !exists(dir, kept) {
			t.Errorf("%s pruned", kept)
		}
	}
}

func TestPruneSourceState_BestEffort(t *testing.T) {
	pruneSourceState("", 30*24*time.Hour, time.Now())
	pruneSourceState(filepath.Join(t.TempDir(), "missing"), 30*24*time.Hour, time.Now())
	pruneSourceState(t.TempDir(), 0, time.Now())
}

// The cleanup runs once per Sender, only with --digest, and gives up quietly
// when it cannot run. (TestResume_ReadsOnlyMissingAndDeliversSourceDigest
// checks that a real send runs it.)
func TestPruneSourceStateOnce(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	touch(t, dir, "stale.json", 31*24*time.Hour, now)
	touch(t, dir, "live.json", time.Hour, now)

	s := NewSender(Config{DigestAlgos: []string{hash.AlgoSHA256}, StateDir: dir})
	s.pruneSourceStateOnce()
	if exists(dir, "stale.json") || !exists(dir, "live.json") {
		t.Fatalf("stale kept=%v live kept=%v", exists(dir, "stale.json"), exists(dir, "live.json"))
	}
	touch(t, dir, "stale2.json", 31*24*time.Hour, now)
	s.pruneSourceStateOnce()
	if !exists(dir, "stale2.json") {
		t.Fatal("cleanup ran twice for one Sender")
	}

	// Without --digest nothing is touched.
	NewSender(Config{StateDir: dir}).pruneSourceStateOnce()
	if !exists(dir, "stale2.json") {
		t.Fatal("cleanup ran without --digest")
	}
	// A state directory that is a file: the cleanup gives up quietly.
	f := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(f, nil, 0o600)
	NewSender(Config{DigestAlgos: []string{hash.AlgoSHA256}, StateDir: f}).pruneSourceStateOnce()
}
