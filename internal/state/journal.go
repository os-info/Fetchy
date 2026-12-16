package state

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// The resume journal <id>.journal is the receiver's durable have-map. It
// replaces the per-piece rewrite of <id>.bitfield and <id>.sidecar.json and
// the in-place <id>.hashes writes (read only to migrate older state).
//
// Layout: a 32-byte header, then records appended in order.
//
//	header: magic "FJOURNL1" | piece count u32 | flags u32 (0) |
//	        piece size u64 | reserved u32 (0) | CRC-32C of bytes [0,28) u32
//	record: body length u32 | CRC-32C of body u32 | body
//	body:   type u8 | piece u32 [| SHA-256 32 bytes for RecordPiece]
//	run:    type u8 | first piece u32 | count u16 [| count SHA-256s for RecordRun]
//
// Run records (RecordRun, RecordRunNoHash) claim count consecutive pieces
// in one record. Only compaction writes them (see journal_compact.go): a
// compacted journal is the header followed by one run per stretch of
// claimed pieces, about 32 bytes per piece instead of 45.
//
// All integers are big-endian. A record claims that the piece's data was
// verified against the sender's SHA-256 AND was durable (fdatasync) before
// the record was written: the receiver syncs the data first, then appends
// and syncs the journal. Replay stops at the first record that is short, has
// a bad length, CRC, type or piece index: that is a torn or corrupt tail, and
// everything after it is ignored (and cut off before new records are added).
// A lost or ignored record only costs a re-probe or resend of that piece; it
// can never make a missing piece look present.
const (
	journalMagic     = "FJOURNL1"
	journalHeaderLen = 32
	journalRunMax    = 1024
	journalMaxBody   = 7 + 32*journalRunMax
)

// Journal record types.
const (
	// RecordPiece: piece verified against its SHA-256, data durable.
	RecordPiece byte = 1
	// RecordPieceNoHash: piece carried over from older resume state whose
	// hash was not saved; the receiver fills the hash at complete.
	RecordPieceNoHash byte = 2
	// RecordRun: count consecutive pieces, each verified and durable, with
	// their SHA-256s. Written by compaction.
	RecordRun byte = 3
	// RecordRunNoHash: count consecutive no-hash pieces. Written by compaction.
	RecordRunNoHash byte = 4
)

// JournalRecord is one have claim.
type JournalRecord struct {
	Type  byte
	Piece uint32
	Sum   [32]byte
}

// JournalReplay describes what OpenJournal read.
type JournalReplay struct {
	Records    int   // pieces claimed by valid records (a run counts each piece)
	ValidBytes int64 // file length up to the last valid record
	TornBytes  int64 // bytes ignored (and truncated) after it
	BadHeader  bool  // a journal existed but its header was unusable
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// ErrJournalBroken is returned after a failed write or sync: the journal's
// on-disk tail is unknown, so it refuses further records.
var ErrJournalBroken = errors.New("state: resume journal failed earlier; reopen to continue")

// Journal is an open, append-only resume journal. Safe for concurrent use.
type Journal struct {
	mu         sync.Mutex
	path       string
	f          *os.File
	size       int64
	pieceCount int
	pieceSize  int64
	broken     bool
	buf        []byte
	refs       int    // sessions sharing this handle (see openJournals)
	key        string // openJournals key
	// compactBase is the size right after the last compaction (0 before
	// the first); MaybeCompact waits for the file to grow 25% past it.
	compactBase int64
}

// openJournals shares one handle per journal file within the process: two
// sessions for the same destination (a sender that reconnected before the
// old session timed out, or a daemon receiving the same case twice) append
// through one offset instead of overwriting each other's records. Another
// process is kept out with an advisory lock.
var (
	openJournalsMu sync.Mutex
	openJournals   = map[string]*Journal{}
)

// ErrJournalLocked means another process holds the journal.
var ErrJournalLocked = errors.New("state: another fetchy process is receiving into this destination (resume journal locked)")

func journalKey(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return filepath.Clean(path)
}

// JournalPath is <dir>/<id>.journal.
func JournalPath(dir, id string) string { return filepath.Join(dir, id+".journal") }

// JournalPath returns the journal path for this store's id.
func (s *Store) JournalPath() string {
	return JournalPath(filepath.Dir(s.bitfieldPath), s.manifestID)
}

func journalHeader(pieceCount int, pieceSize int64) []byte {
	h := make([]byte, journalHeaderLen)
	copy(h, journalMagic)
	binary.BigEndian.PutUint32(h[8:], uint32(pieceCount))
	binary.BigEndian.PutUint64(h[16:], uint64(pieceSize))
	binary.BigEndian.PutUint32(h[28:], crc32.Checksum(h[:28], castagnoli))
	return h
}

func appendRecord(dst []byte, r JournalRecord) []byte {
	var body [1 + 4 + 32]byte
	body[0] = r.Type
	binary.BigEndian.PutUint32(body[1:], r.Piece)
	n := 5
	if r.Type == RecordPiece {
		copy(body[5:], r.Sum[:])
		n = len(body)
	}
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:], uint32(n))
	binary.BigEndian.PutUint32(hdr[4:], crc32.Checksum(body[:n], castagnoli))
	dst = append(dst, hdr[:]...)
	return append(dst, body[:n]...)
}

// OpenJournal replays <dir>/<id>.journal into have and hashes (len =
// pieceCount each) and opens it for appending. It returns a nil Journal (and
// no error) when there is no usable journal: none exists, or its header is
// for another piece layout or damaged (BadHeader; the file is moved to
// <id>.journal.bad). The caller then migrates older state with CreateJournal.
// A torn or corrupt tail is cut off at the last valid record and synced
// before the journal is returned.
func OpenJournal(dir, id string, pieceCount int, pieceSize int64, have *Bitfield, hashes [][32]byte) (*Journal, JournalReplay, error) {
	var rep JournalReplay
	if !validManifestID.MatchString(id) {
		return nil, rep, fmt.Errorf("invalid manifest ID: %q", id)
	}
	path := JournalPath(dir, id)
	key := journalKey(path)
	openJournalsMu.Lock()
	defer openJournalsMu.Unlock()
	if j := openJournals[key]; j != nil {
		j.mu.Lock()
		defer j.mu.Unlock()
		if j.pieceCount != pieceCount || j.pieceSize != pieceSize {
			return nil, rep, fmt.Errorf("state: journal %s is open with another piece layout", path)
		}
		if j.broken || j.f == nil {
			return nil, rep, ErrJournalBroken
		}
		off, n := replayRecords(bufio.NewReaderSize(io.NewSectionReader(j.f, journalHeaderLen, j.size-journalHeaderLen), 1<<20), pieceCount, have, hashes)
		rep.Records, rep.ValidBytes = n, journalHeaderLen+off
		j.refs++
		return j, rep, nil
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, rep, nil
		}
		return nil, rep, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = f.Close()
		}
	}()
	st, err := f.Stat()
	if err != nil {
		return nil, rep, err
	}
	if !st.Mode().IsRegular() {
		return nil, rep, fmt.Errorf("state: journal %s is not a regular file", path)
	}
	if err := lockFile(f); err != nil {
		return nil, rep, err
	}
	// A compaction that never reached its rename left only its temp file;
	// the journal itself is intact. We hold the lock, so nobody else is
	// compacting it.
	removeCompactTemp(path)
	br := bufio.NewReaderSize(f, 1<<20)
	hdr := make([]byte, journalHeaderLen)
	if _, err := io.ReadFull(br, hdr); err != nil || string(hdr) != string(journalHeader(pieceCount, pieceSize)) {
		rep.BadHeader = true
		if err := os.Rename(path, path+".bad"); err != nil {
			return nil, rep, fmt.Errorf("state: set aside unusable journal: %w", err)
		}
		return nil, rep, syncDir(dir)
	}
	off, n := replayRecords(br, pieceCount, have, hashes)
	off += journalHeaderLen
	rep.Records = n
	rep.ValidBytes = off
	rep.TornBytes = st.Size() - off
	if rep.TornBytes > 0 {
		if err := f.Truncate(off); err != nil {
			return nil, rep, fmt.Errorf("state: cut torn journal tail: %w", err)
		}
		if err := datasync(f); err != nil {
			return nil, rep, fmt.Errorf("state: sync journal: %w", err)
		}
	}
	keep = true
	j := &Journal{path: path, f: f, size: off, pieceCount: pieceCount, pieceSize: pieceSize, refs: 1, key: key}
	openJournals[key] = j
	return j, rep, nil
}

// replayRecords applies records from r until the first invalid one and
// returns the bytes consumed by valid records and the pieces they claim.
func replayRecords(r io.Reader, pieceCount int, have *Bitfield, hashes [][32]byte) (int64, int) {
	return scanRecords(r, pieceCount, func(first uint32, cnt int, sums []byte) {
		for k := 0; k < cnt; k++ {
			p := first + uint32(k)
			if sums != nil {
				copy(hashes[p][:], sums[k*32:k*32+32])
			}
			have.Set(p)
		}
	})
}

// scanRecords calls fn for each valid record in r, in order, until the
// first invalid one: a short, oversized or CRC-failing record, an unknown
// type, a body length that does not match the type, or a piece outside
// [0, pieceCount). sums holds cnt SHA-256s, or is nil for no-hash records.
// It returns the bytes consumed by valid records and the pieces claimed.
func scanRecords(r io.Reader, pieceCount int, fn func(first uint32, cnt int, sums []byte)) (int64, int) {
	var off int64
	count := 0
	var rh [8]byte
	body := make([]byte, journalMaxBody)
	for {
		if _, err := io.ReadFull(r, rh[:]); err != nil {
			break
		}
		n := binary.BigEndian.Uint32(rh[0:])
		if n < 5 || n > journalMaxBody {
			break
		}
		if _, err := io.ReadFull(r, body[:n]); err != nil {
			break
		}
		if crc32.Checksum(body[:n], castagnoli) != binary.BigEndian.Uint32(rh[4:]) {
			break
		}
		typ := body[0]
		piece := binary.BigEndian.Uint32(body[1:])
		if int(piece) >= pieceCount {
			break
		}
		cnt := 1
		var sums []byte
		switch {
		case typ == RecordPiece && n == 37:
			sums = body[5:37]
		case typ == RecordPieceNoHash && n == 5:
		case (typ == RecordRun || typ == RecordRunNoHash) && n >= 7:
			cnt = int(binary.BigEndian.Uint16(body[5:7]))
			want := uint32(7)
			if typ == RecordRun {
				want += 32 * uint32(cnt)
			}
			if cnt == 0 || cnt > journalRunMax || n != want || uint64(piece)+uint64(cnt) > uint64(pieceCount) {
				return off, count
			}
			if typ == RecordRun {
				sums = body[7:n]
			}
		default:
			return off, count
		}
		fn(piece, cnt, sums)
		count += cnt
		off += 8 + int64(n)
	}
	return off, count
}

// CreateJournal writes a new journal holding seed (records migrated from
// older state) and opens it. The file is built under a temp name, synced,
// renamed into place and the directory synced, so a crash leaves either no
// journal or a complete one.
func CreateJournal(dir, id string, pieceCount int, pieceSize int64, seed []JournalRecord) (*Journal, error) {
	if !validManifestID.MatchString(id) {
		return nil, fmt.Errorf("invalid manifest ID: %q", id)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".fetchy-journal-*.tmp")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	fail := func(err error) (*Journal, error) {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := tmp.Chmod(0600); err != nil {
		return fail(err)
	}
	w := bufio.NewWriterSize(tmp, 1<<20)
	if _, err := w.Write(journalHeader(pieceCount, pieceSize)); err != nil {
		return fail(err)
	}
	size := int64(journalHeaderLen)
	var rec []byte
	for _, r := range seed {
		if int(r.Piece) >= pieceCount {
			return fail(fmt.Errorf("state: journal seed piece %d out of range", r.Piece))
		}
		rec = appendRecord(rec[:0], r)
		if _, err := w.Write(rec); err != nil {
			return fail(err)
		}
		size += int64(len(rec))
	}
	if err := w.Flush(); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	path := JournalPath(dir, id)
	key := journalKey(path)
	openJournalsMu.Lock()
	defer openJournalsMu.Unlock()
	if openJournals[key] != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("state: journal %s is already open", path)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := syncDir(dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	j := &Journal{path: path, f: f, size: size, pieceCount: pieceCount, pieceSize: pieceSize, refs: 1, key: key}
	openJournals[key] = j
	return j, nil
}

// Append writes records after the last valid one. They are not durable until
// Sync returns. The caller must have made each piece's data durable first.
func (j *Journal) Append(recs []JournalRecord) error {
	if j == nil || len(recs) == 0 {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.broken || j.f == nil {
		return ErrJournalBroken
	}
	j.buf = j.buf[:0]
	for _, r := range recs {
		if int(r.Piece) >= j.pieceCount || (r.Type != RecordPiece && r.Type != RecordPieceNoHash) {
			return fmt.Errorf("state: bad journal record (type %d, piece %d)", r.Type, r.Piece)
		}
		j.buf = appendRecord(j.buf, r)
	}
	n, err := j.f.WriteAt(j.buf, j.size)
	if err != nil || n != len(j.buf) {
		// Leave no partial record behind for the next append to follow.
		_ = j.f.Truncate(j.size)
		j.broken = true
		if err == nil {
			err = io.ErrShortWrite
		}
		return fmt.Errorf("state: append resume journal: %w", err)
	}
	j.size += int64(n)
	if cap(j.buf) > 1<<20 {
		j.buf = nil
	}
	return nil
}

// Sync makes every appended record durable.
func (j *Journal) Sync() error {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.broken || j.f == nil {
		return ErrJournalBroken
	}
	if err := datasync(j.f); err != nil {
		// After a failed fsync the kernel may drop the dirty pages: never
		// trust this file handle again.
		j.broken = true
		return fmt.Errorf("state: sync resume journal: %w", err)
	}
	return nil
}

// Size is the journal length in bytes (header plus appended records).
func (j *Journal) Size() int64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.size
}

// Path is the journal file path.
func (j *Journal) Path() string { return j.path }

// Close releases this session's use of the journal; the file is closed
// (and its lock dropped) when the last session sharing it closes. It does
// not sync.
func (j *Journal) Close() error {
	if j == nil {
		return nil
	}
	openJournalsMu.Lock()
	defer openJournalsMu.Unlock()
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.f == nil {
		return nil
	}
	if j.refs--; j.refs > 0 {
		return nil
	}
	if openJournals[j.key] == j {
		delete(openJournals, j.key)
	}
	err := j.f.Close()
	j.f = nil
	return err
}

// syncDir fsyncs a directory so a create or rename in it is durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil && !syncDirUnsupported(err) {
		return err
	}
	return nil
}
