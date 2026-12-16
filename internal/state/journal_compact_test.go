package state

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"math/rand/v2"
	"os"
	"testing"
)

// writeMessyJournal appends n pieces' worth of records the way a long
// receive with resumes leaves them: out of order, in batches, with gaps,
// duplicates, no-hash claims later given a hash, and hashes followed by a
// no-hash claim (which must not clear them).
func writeMessyJournal(t testing.TB, j *Journal, n int, seed uint64) {
	t.Helper()
	r := rand.New(rand.NewPCG(seed, 7))
	order := r.Perm(n)
	var recs []JournalRecord
	for i, p := range order {
		switch {
		case p%17 == 3: // gap: never claimed
			continue
		case p%11 == 5: // no-hash now, hash later
			recs = append(recs, JournalRecord{Type: RecordPieceNoHash, Piece: uint32(p)})
		case p%13 == 2: // no-hash only
			recs = append(recs, JournalRecord{Type: RecordPieceNoHash, Piece: uint32(p)})
		default:
			recs = append(recs, JournalRecord{Type: RecordPiece, Piece: uint32(p), Sum: sumOf(p)})
			if p%7 == 1 { // duplicate, then a no-hash claim that must not clear it
				recs = append(recs, JournalRecord{Type: RecordPiece, Piece: uint32(p), Sum: sumOf(p)},
					JournalRecord{Type: RecordPieceNoHash, Piece: uint32(p)})
			}
		}
		if len(recs) > 200 || i == n-1 {
			if err := j.Append(recs); err != nil {
				t.Fatal(err)
			}
			recs = recs[:0]
		}
	}
	for p := 0; p < n; p++ {
		if p%11 == 5 && p%17 != 3 {
			recs = append(recs, JournalRecord{Type: RecordPiece, Piece: uint32(p), Sum: sumOf(p)})
		}
	}
	if err := j.Append(recs); err != nil {
		t.Fatal(err)
	}
	if err := j.Sync(); err != nil {
		t.Fatal(err)
	}
}

func snapshotOf(t *testing.T, dir string, n int) (*Bitfield, [][32]byte, JournalReplay) {
	t.Helper()
	j, have, hashes, rep := reopen(t, dir, n)
	_ = j.Close()
	return have, hashes, rep
}

func sameState(t *testing.T, what string, h1 *Bitfield, s1 [][32]byte, h2 *Bitfield, s2 [][32]byte) {
	t.Helper()
	for p := 0; p < h1.N(); p++ {
		if h1.Has(uint32(p)) != h2.Has(uint32(p)) || s1[p] != s2[p] {
			t.Fatalf("%s: piece %d differs (have %v/%v)", what, p, h1.Has(uint32(p)), h2.Has(uint32(p)))
		}
	}
}

func setCompactSegment(t *testing.T, n int) {
	old := compactSegment
	compactSegment = n
	t.Cleanup(func() { compactSegment = old })
}

// The snapshot replays to exactly the have-bits and hashes the original
// journal replays to, is smaller, and later appends follow it.
func TestJournalCompact_SnapshotReplaysIdentically(t *testing.T) {
	for _, seg := range []int{1 << 20, 700, 1} {
		dir := t.TempDir()
		const n = 5000
		setCompactSegment(t, seg)
		j := newTestJournal(t, dir, n)
		writeMessyJournal(t, j, n, 1)
		before := j.Size()
		_ = j.Close()
		wantHave, wantHashes, _ := snapshotOf(t, dir, n)

		j, _, _, _ = reopen(t, dir, n)
		if err := j.Compact(); err != nil {
			t.Fatal(err)
		}
		after := j.Size()
		if seg > 1 && after >= before*3/4 { // seg=1: one run per piece
			t.Fatalf("seg=%d: compacted %d -> %d bytes", seg, before, after)
		}
		if info, err := os.Stat(JournalPath(dir, "rk")); err != nil || info.Size() != after || info.Mode().Perm() != 0600 {
			t.Fatalf("seg=%d: on disk %v %v, want %d bytes mode 0600", seg, info, err, after)
		}
		if _, err := os.Stat(compactTempPath(JournalPath(dir, "rk"))); !os.IsNotExist(err) {
			t.Fatalf("seg=%d: temp file left: %v", seg, err)
		}
		// Append after compaction: piece 3 was a gap.
		appendPieces(t, j, 3)
		_ = j.Close()
		gotHave, gotHashes, rep := snapshotOf(t, dir, n)
		if rep.TornBytes != 0 {
			t.Fatalf("seg=%d: torn bytes %d after compaction", seg, rep.TornBytes)
		}
		if !gotHave.Has(3) || gotHashes[3] != sumOf(3) {
			t.Fatalf("seg=%d: append after compaction lost", seg)
		}
		gotHave.Clear(3)
		gotHashes[3] = [32]byte{}
		sameState(t, "after compaction", wantHave, wantHashes, gotHave, gotHashes)
		if rep.Records != wantHave.Count()+1 {
			t.Fatalf("seg=%d: replayed %d claims, want %d", seg, rep.Records, wantHave.Count()+1)
		}
	}
}

// Long stretches split into runs of at most journalRunMax pieces.
func TestJournalCompact_RunsSplitAtMax(t *testing.T) {
	dir := t.TempDir()
	const n = 3000
	j := newTestJournal(t, dir, n)
	defer func() { _ = j.Close() }()
	all := make([]int, n)
	for i := range all {
		all[i] = i
	}
	appendPieces(t, j, all...)
	if err := j.Compact(); err != nil {
		t.Fatal(err)
	}
	// 1024 + 1024 + 952 pieces: three run records.
	want := int64(journalHeaderLen) + 3*(8+7) + 32*n
	if j.Size() != want {
		t.Fatalf("size %d, want %d", j.Size(), want)
	}
}

// A snapshot cut anywhere keeps exactly the whole runs before the cut.
func TestJournalCompact_TornSnapshotKeepsWholeRuns(t *testing.T) {
	dir := t.TempDir()
	const n = 2100 // runs of 1024, 1024, 52
	j := newTestJournal(t, dir, n)
	all := make([]int, n)
	for i := range all {
		all[i] = i
	}
	appendPieces(t, j, all...)
	if err := j.Compact(); err != nil {
		t.Fatal(err)
	}
	_ = j.Close()
	path := JournalPath(dir, "rk")
	full, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	run := int64(8 + 7 + 32*1024)
	ends := []int64{journalHeaderLen, journalHeaderLen + run, journalHeaderLen + 2*run, int64(len(full))}
	claims := []int{0, 1024, 2048, n}
	for cut := int64(journalHeaderLen); cut <= int64(len(full)); cut++ {
		// Every length near a record boundary, and a sample elsewhere.
		near := false
		for _, e := range ends {
			if cut >= e-9 && cut <= e+9 {
				near = true
			}
		}
		if !near && cut%997 != 0 {
			continue
		}
		if err := os.WriteFile(path, full[:cut], 0600); err != nil {
			t.Fatal(err)
		}
		want := 0
		for i, e := range ends {
			if cut >= e {
				want = claims[i]
			}
		}
		have, hashes, rep := snapshotOf(t, dir, n)
		if have.Count() != want || rep.Records != want {
			t.Fatalf("cut %d: %d claims (rep %d), want %d", cut, have.Count(), rep.Records, want)
		}
		for p := 0; p < want; p++ {
			if !have.Has(uint32(p)) || hashes[p] != sumOf(p) {
				t.Fatalf("cut %d: piece %d wrong", cut, p)
			}
		}
	}
}

func rawRecord(body []byte) []byte {
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:], uint32(len(body)))
	binary.BigEndian.PutUint32(hdr[4:], crc32.Checksum(body, castagnoli))
	return append(hdr[:], body...)
}

// Run records that are out of range or inconsistent stop replay like any
// other damaged record: they never claim a piece.
func TestJournalCompact_BadRunsStopReplay(t *testing.T) {
	run := func(typ byte, first uint32, cnt uint16, hashes int) []byte {
		b := []byte{typ, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[1:], first)
		binary.BigEndian.PutUint16(b[5:], cnt)
		return append(b, make([]byte, 32*hashes)...)
	}
	cases := map[string][]byte{
		"count zero":          run(RecordRunNoHash, 0, 0, 0),
		"past piece count":    run(RecordRunNoHash, 95, 6, 0),
		"too few hashes":      run(RecordRun, 0, 3, 2),
		"too many hashes":     run(RecordRun, 0, 2, 3),
		"no-hash with hashes": run(RecordRunNoHash, 0, 1, 1),
		"count over max":      run(RecordRunNoHash, 0, journalRunMax+1, 0),
	}
	for name, body := range cases {
		dir := t.TempDir()
		j := newTestJournal(t, dir, 100)
		appendPieces(t, j, 50)
		_ = j.Close()
		path := JournalPath(dir, "rk")
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		good := run(RecordRunNoHash, 60, 2, 0)
		_, _ = f.Write(append(rawRecord(body), rawRecord(good)...))
		_ = f.Close()
		have, _, rep := snapshotOf(t, dir, 100)
		if have.Count() != 1 || !have.Has(50) || rep.TornBytes == 0 {
			t.Fatalf("%s: have %d pieces, torn %d", name, have.Count(), rep.TornBytes)
		}
	}
}

// MaybeCompact waits for the minimum size, then for 25% growth past the
// last snapshot.
func TestJournalMaybeCompact_Threshold(t *testing.T) {
	old := compactMinSize
	compactMinSize = 4 << 10
	t.Cleanup(func() { compactMinSize = old })
	dir := t.TempDir()
	const n = 4000
	j := newTestJournal(t, dir, n)
	defer func() { _ = j.Close() }()
	next := 0
	add := func(k int) {
		ps := make([]int, k)
		for i := range ps {
			ps[i] = next
			next++
		}
		appendPieces(t, j, ps...)
	}
	add(50) // 32 + 50*45 bytes: under the minimum
	if did, err := j.MaybeCompact(); did || err != nil {
		t.Fatalf("compacted a %d-byte journal (%v)", j.Size(), err)
	}
	add(100)
	did, err := j.MaybeCompact()
	if !did || err != nil {
		t.Fatalf("did not compact %d bytes: %v", j.Size(), err)
	}
	base := j.Size()
	if did, _ := j.MaybeCompact(); did {
		t.Fatal("compacted again with no growth")
	}
	for j.Size() < base+base/4 {
		if did, _ := j.MaybeCompact(); did {
			t.Fatalf("compacted at %d, before 25%% growth past %d", j.Size(), base)
		}
		add(1)
	}
	if did, err := j.MaybeCompact(); !did || err != nil {
		t.Fatalf("did not compact after 25%% growth: %v", err)
	}
}

// Two sessions sharing a handle: one compacts, the other keeps appending
// through the same (swapped) file.
func TestJournalCompact_SharedHandle(t *testing.T) {
	dir := t.TempDir()
	const n = 300
	j1 := newTestJournal(t, dir, n)
	appendPieces(t, j1, 1, 2, 3)
	j2, have, _, _ := reopen(t, dir, n)
	if have.Count() != 3 {
		t.Fatalf("shared replay %d", have.Count())
	}
	if err := j1.Compact(); err != nil {
		t.Fatal(err)
	}
	appendPieces(t, j2, 4)
	_ = j1.Close()
	_ = j2.Close()
	got, _, _ := snapshotOf(t, dir, n)
	if got.Count() != 4 || !got.Has(4) {
		t.Fatalf("after shared compaction: %d pieces", got.Count())
	}
}

// A compaction killed before its rename leaves a temp file (possibly torn);
// the next open deletes it and replays the untouched journal.
func TestJournalCompact_StaleTempIgnored(t *testing.T) {
	dir := t.TempDir()
	const n = 500
	j := newTestJournal(t, dir, n)
	writeMessyJournal(t, j, n, 2)
	_ = j.Close()
	wantHave, wantHashes, _ := snapshotOf(t, dir, n)
	tmp := compactTempPath(JournalPath(dir, "rk"))
	if err := os.WriteFile(tmp, bytes.Repeat([]byte{0xA5}, 777), 0600); err != nil {
		t.Fatal(err)
	}
	gotHave, gotHashes, _ := snapshotOf(t, dir, n)
	sameState(t, "stale temp", wantHave, wantHashes, gotHave, gotHashes)
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatalf("stale temp not removed: %v", err)
	}
}

// A no-op on an empty journal and on nil.
func TestJournalCompact_EmptyAndNil(t *testing.T) {
	var nj *Journal
	if err := nj.Compact(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	j := newTestJournal(t, dir, 10)
	if err := j.Compact(); err != nil {
		t.Fatal(err)
	}
	if j.Size() != journalHeaderLen {
		t.Fatalf("empty snapshot %d bytes", j.Size())
	}
	_ = j.Close()
	if err := j.Compact(); err == nil {
		t.Fatal("compact after close must fail")
	}
}
