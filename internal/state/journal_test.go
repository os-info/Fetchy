package state

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func sumOf(i int) [32]byte { return sha256.Sum256([]byte{byte(i), byte(i >> 8)}) }

func newTestJournal(t *testing.T, dir string, n int) *Journal {
	t.Helper()
	j, err := CreateJournal(dir, "rk", n, 4<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func reopen(t *testing.T, dir string, n int) (*Journal, *Bitfield, [][32]byte, JournalReplay) {
	t.Helper()
	have := NewBitfield(n)
	hashes := make([][32]byte, n)
	j, rep, err := OpenJournal(dir, "rk", n, 4<<20, have, hashes)
	if err != nil {
		t.Fatal(err)
	}
	return j, have, hashes, rep
}

func appendPieces(t *testing.T, j *Journal, pieces ...int) {
	t.Helper()
	var recs []JournalRecord
	for _, p := range pieces {
		recs = append(recs, JournalRecord{Type: RecordPiece, Piece: uint32(p), Sum: sumOf(p)})
	}
	if err := j.Append(recs); err != nil {
		t.Fatal(err)
	}
	if err := j.Sync(); err != nil {
		t.Fatal(err)
	}
}

func TestJournal_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	j := newTestJournal(t, dir, 100)
	appendPieces(t, j, 0, 7, 99)
	if err := j.Append([]JournalRecord{{Type: RecordPieceNoHash, Piece: 5}}); err != nil {
		t.Fatal(err)
	}
	if err := j.Sync(); err != nil {
		t.Fatal(err)
	}
	_ = j.Close()
	j2, have, hashes, rep := reopen(t, dir, 100)
	defer func() { _ = j2.Close() }()
	if rep.Records != 4 || rep.TornBytes != 0 || have.Count() != 4 {
		t.Fatalf("rep=%+v count=%d", rep, have.Count())
	}
	for _, p := range []int{0, 7, 99} {
		if !have.Has(uint32(p)) || hashes[p] != sumOf(p) {
			t.Fatalf("piece %d not replayed", p)
		}
	}
	if !have.Has(5) || hashes[5] != ([32]byte{}) {
		t.Fatal("no-hash record must set have and leave the hash unknown")
	}
	if info, err := os.Stat(JournalPath(dir, "rk")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("journal mode: %v %v", info, err)
	}
}

// A crash can cut the last record anywhere. Replay keeps every whole record,
// drops the torn one, cuts it off, and later appends follow the last valid
// record (not the garbage).
func TestJournal_TornTailEveryLength(t *testing.T) {
	recLen := int64(len(appendRecord(nil, JournalRecord{Type: RecordPiece, Piece: 1})))
	for cut := int64(1); cut < recLen; cut++ {
		dir := t.TempDir()
		j := newTestJournal(t, dir, 10)
		appendPieces(t, j, 1, 2)
		_ = j.Close()
		path := JournalPath(dir, "rk")
		info, _ := os.Stat(path)
		if err := os.Truncate(path, info.Size()-cut); err != nil {
			t.Fatal(err)
		}
		j2, have, _, rep := reopen(t, dir, 10)
		if !have.Has(1) || have.Has(2) || rep.Records != 1 || rep.TornBytes != recLen-cut {
			t.Fatalf("cut %d: have1=%v have2=%v rep=%+v", cut, have.Has(1), have.Has(2), rep)
		}
		appendPieces(t, j2, 3)
		_ = j2.Close()
		j3, have3, _, rep3 := reopen(t, dir, 10)
		_ = j3.Close()
		if !have3.Has(1) || have3.Has(2) || !have3.Has(3) || rep3.TornBytes != 0 {
			t.Fatalf("cut %d: after append have=%v,%v,%v rep=%+v", cut, have3.Has(1), have3.Has(2), have3.Has(3), rep3)
		}
	}
}

func TestJournal_CorruptRecordsStopReplay(t *testing.T) {
	recLen := int64(len(appendRecord(nil, JournalRecord{Type: RecordPiece, Piece: 1})))
	cases := map[string]func(b []byte){
		"crc in last record":  func(b []byte) { b[len(b)-1] ^= 0xff },
		"body of middle":      func(b []byte) { b[journalHeaderLen+recLen+12] ^= 0x01 },
		"length field huge":   func(b []byte) { b[journalHeaderLen+2*recLen] = 0x7f },
		"length field zero":   func(b []byte) { copy(b[journalHeaderLen+2*recLen:], []byte{0, 0, 0, 0}) },
		"piece out of range":  func(b []byte) {},
		"zero-filled tail":    func(b []byte) {},
		"unknown record type": func(b []byte) {},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			j := newTestJournal(t, dir, 10)
			appendPieces(t, j, 1, 2, 3)
			_ = j.Close()
			path := JournalPath(dir, "rk")
			b, _ := os.ReadFile(path)
			want := []bool{true, true, false}
			switch name {
			case "body of middle":
				want = []bool{true, false, false}
			case "piece out of range":
				b = appendRecord(b, JournalRecord{Type: RecordPiece, Piece: 10})
				b = appendRecord(b, JournalRecord{Type: RecordPiece, Piece: 4})
				want = []bool{true, true, true}
			case "zero-filled tail":
				b = append(b, make([]byte, 4096)...)
				want = []bool{true, true, true}
			case "unknown record type":
				b = appendRecord(b, JournalRecord{Type: 9, Piece: 4})
				want = []bool{true, true, true}
			}
			mutate(b)
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
			j2, have, _, rep := reopen(t, dir, 10)
			defer func() { _ = j2.Close() }()
			for i, w := range want {
				if have.Has(uint32(i+1)) != w {
					t.Fatalf("piece %d have=%v want %v (rep %+v)", i+1, !w, w, rep)
				}
			}
			if have.Has(4) {
				t.Fatal("record after a bad one was replayed")
			}
			if rep.TornBytes <= 0 {
				t.Fatalf("torn bytes not reported: %+v", rep)
			}
			if info, _ := os.Stat(path); info.Size() != rep.ValidBytes {
				t.Fatalf("tail not cut: size %d valid %d", info.Size(), rep.ValidBytes)
			}
		})
	}
}

func TestJournal_BadHeaderSetAside(t *testing.T) {
	for name, mutate := range map[string]func(dir string){
		"corrupt": func(dir string) {
			path := JournalPath(dir, "rk")
			b, _ := os.ReadFile(path)
			b[3] ^= 0xff
			_ = os.WriteFile(path, b, 0600)
		},
		"empty":      func(dir string) { _ = os.WriteFile(JournalPath(dir, "rk"), nil, 0600) },
		"other size": func(dir string) {},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			j := newTestJournal(t, dir, 10)
			appendPieces(t, j, 1)
			_ = j.Close()
			mutate(dir)
			n := 10
			if name == "other size" {
				n = 11
			}
			have := NewBitfield(n)
			j2, rep, err := OpenJournal(dir, "rk", n, 4<<20, have, make([][32]byte, n))
			if err != nil || j2 != nil || !rep.BadHeader || have.Count() != 0 {
				t.Fatalf("j=%v rep=%+v err=%v count=%d", j2, rep, err, have.Count())
			}
			if _, err := os.Stat(JournalPath(dir, "rk") + ".bad"); err != nil {
				t.Fatal("unusable journal not set aside")
			}
		})
	}
}

func TestJournal_MissingIsNotAnError(t *testing.T) {
	have := NewBitfield(3)
	j, rep, err := OpenJournal(t.TempDir(), "rk", 3, 4<<20, have, make([][32]byte, 3))
	if j != nil || err != nil || rep.BadHeader {
		t.Fatalf("j=%v rep=%+v err=%v", j, rep, err)
	}
}

func TestJournal_CreateWithSeedAndRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	seed := []JournalRecord{{Type: RecordPiece, Piece: 2, Sum: sumOf(2)}, {Type: RecordPieceNoHash, Piece: 4}}
	j, err := CreateJournal(dir, "rk", 10, 4<<20, seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Append([]JournalRecord{{Type: RecordPiece, Piece: 10}}); err == nil {
		t.Fatal("out-of-range append accepted")
	}
	_ = j.Close()
	j2, have, hashes, _ := reopen(t, dir, 10)
	_ = j2.Close()
	if !have.Has(2) || !have.Has(4) || have.Count() != 2 || hashes[2] != sumOf(2) {
		t.Fatal("seed not replayed")
	}
	if _, err := CreateJournal(dir, "../x", 10, 4<<20, nil); err == nil {
		t.Fatal("unsafe id accepted")
	}
	if _, err := CreateJournal(dir, "rk2", 10, 4<<20, []JournalRecord{{Type: RecordPiece, Piece: 11}}); err == nil {
		t.Fatal("out-of-range seed accepted")
	}
	if m, _ := filepath.Glob(filepath.Join(dir, ".fetchy-journal-*")); len(m) != 0 {
		t.Fatalf("temp files left: %v", m)
	}
}

// Two sessions in one process share one handle (one append offset).
func TestJournal_SharedWithinProcess(t *testing.T) {
	dir := t.TempDir()
	j := newTestJournal(t, dir, 10)
	appendPieces(t, j, 1)
	j2, have, _, rep := reopen(t, dir, 10)
	if j2 != j || rep.Records != 1 || !have.Has(1) {
		t.Fatalf("second open: same=%v rep=%+v", j2 == j, rep)
	}
	appendPieces(t, j2, 2)
	appendPieces(t, j, 3)
	_ = j2.Close()
	appendPieces(t, j, 4) // still open for the first session
	_ = j.Close()
	j3, have3, _, rep3 := reopen(t, dir, 10)
	defer func() { _ = j3.Close() }()
	if have3.Count() != 4 || rep3.TornBytes != 0 {
		t.Fatalf("count=%d rep=%+v", have3.Count(), rep3)
	}
}

func TestJournal_BrokenAfterCloseRefusesAppend(t *testing.T) {
	j := newTestJournal(t, t.TempDir(), 10)
	_ = j.Close()
	if err := j.Append([]JournalRecord{{Type: RecordPiece, Piece: 1}}); !errors.Is(err, ErrJournalBroken) {
		t.Fatalf("append after close: %v", err)
	}
}

// Replay streams the file: a large journal is not read into memory at once
// and replays quickly (5M pieces is about 20 TB at 4 MiB).
func TestJournal_LargeReplay(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	const n = 1 << 20
	dir := t.TempDir()
	j := newTestJournal(t, dir, n)
	recs := make([]JournalRecord, 0, 4096)
	for i := 0; i < n; i++ {
		recs = append(recs, JournalRecord{Type: RecordPiece, Piece: uint32(i)})
		if len(recs) == cap(recs) {
			if err := j.Append(recs); err != nil {
				t.Fatal(err)
			}
			recs = recs[:0]
		}
	}
	_ = j.Sync()
	_ = j.Close()
	j2, have, _, rep := reopen(t, dir, n)
	_ = j2.Close()
	if !have.Full() || rep.Records != n {
		t.Fatalf("count=%d rep=%+v", have.Count(), rep)
	}
}
