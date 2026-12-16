package state

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// Journal compaction.
//
// The journal only grows: about 45 bytes per verified piece (about 225 MB
// for 20 TB in 4 MiB pieces), plus a record for each hash filled at
// complete. Compaction rewrites it as a snapshot: the same header, then one
// run record per stretch of consecutive claimed pieces (about 32 bytes per
// piece). Replay of a snapshot gives exactly the have-bits and hashes the
// old file gave.
//
// It is crash safe at every step because the old journal is never touched:
//
//  1. write the snapshot to <journal>.compact.tmp (locked like the journal)
//  2. fsync the temp file
//  3. rename it over the journal (atomic)
//  4. fsync the directory
//
// A crash before 3 leaves the old journal (complete: every record in it was
// synced before compaction started) and a stray temp file, which the next
// OpenJournal deletes. A crash after 3 leaves the synced snapshot. If power
// is lost between 3 and 4 the directory may still name the old journal,
// which is also complete; at worst records appended after the rename are
// lost, which costs a re-probe of those pieces and never claims a missing
// one. Records are not appended to the snapshot until it has replaced the
// old file.

// compactMinSize is the smallest journal MaybeCompact rewrites (about
// 93,000 pieces, 364 GB in 4 MiB pieces). A variable for tests.
var compactMinSize int64 = 4 << 20

// compactSegment is how many pieces one pass over the old journal collects.
// Each pass holds 33 bytes per piece, so memory stays at about 33 MiB however
// large the transfer. A variable for tests.
var compactSegment = 1 << 20

// compactHook, when set (tests only), is called after each compaction step:
// "segment", "written", "synced", "renamed", "done".
var compactHook func(step string)

func hookCompact(step string) {
	if compactHook != nil {
		compactHook(step)
	}
}

func compactTempPath(journalPath string) string { return journalPath + ".compact.tmp" }

func removeCompactTemp(journalPath string) { _ = os.Remove(compactTempPath(journalPath)) }

// MaybeCompact compacts the journal when it is at least compactMinSize and
// has grown by a quarter since the last compaction. Rewrites therefore cost
// a small constant factor of the bytes appended, and a compacted journal
// stays under about 40 bytes per piece. It reports whether it compacted.
// A failed compaction leaves the journal as it was (and usable) unless the
// error is ErrJournalBroken.
func (j *Journal) MaybeCompact() (bool, error) {
	if j == nil {
		return false, nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.broken || j.f == nil {
		return false, ErrJournalBroken
	}
	if j.size < compactMinSize || j.size < j.compactBase+j.compactBase/4 {
		return false, nil
	}
	if err := j.compactLocked(); err != nil {
		// Try again only after another quarter of growth.
		j.compactBase = j.size
		return false, err
	}
	return true, nil
}

// Compact rewrites the journal as a snapshot now. Records appended before it
// must have been synced (the receiver compacts only right after a Sync).
func (j *Journal) Compact() error {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.broken || j.f == nil {
		return ErrJournalBroken
	}
	return j.compactLocked()
}

func appendRun(dst []byte, typ byte, first uint32, sums [][32]byte, cnt int) []byte {
	n := 7
	if typ == RecordRun {
		n += 32 * cnt
	}
	start := len(dst)
	dst = append(dst, make([]byte, 8+n)...)
	body := dst[start+8:]
	body[0] = typ
	binary.BigEndian.PutUint32(body[1:], first)
	binary.BigEndian.PutUint16(body[5:], uint16(cnt))
	if typ == RecordRun {
		for k := 0; k < cnt; k++ {
			copy(body[7+32*k:], sums[k][:])
		}
	}
	binary.BigEndian.PutUint32(dst[start:], uint32(n))
	binary.BigEndian.PutUint32(dst[start+4:], crc32.Checksum(body, castagnoli))
	return dst
}

func (j *Journal) compactLocked() (err error) {
	dir := filepath.Dir(j.path)
	tmpPath := compactTempPath(j.path)
	_ = os.Remove(tmpPath)
	tf, err := os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("state: compact resume journal: %w", err)
	}
	swapped := false
	defer func() {
		if !swapped {
			_ = tf.Close()
			_ = os.Remove(tmpPath)
		}
		if err != nil {
			err = fmt.Errorf("state: compact resume journal: %w", err)
		}
	}()
	if err := lockFile(tf); err != nil {
		return err
	}
	w := bufio.NewWriterSize(tf, 1<<20)
	if _, err := w.Write(journalHeader(j.pieceCount, j.pieceSize)); err != nil {
		return err
	}
	size := int64(journalHeaderLen)
	seg := compactSegment
	if seg > j.pieceCount {
		seg = j.pieceCount
	}
	kind := make([]byte, seg)
	sums := make([][32]byte, seg)
	var rec []byte
	body := j.size - journalHeaderLen
	for base := 0; base < j.pieceCount; base += seg {
		n := seg
		if base+n > j.pieceCount {
			n = j.pieceCount - base
		}
		clear(kind[:n])
		off, _ := scanRecords(bufio.NewReaderSize(io.NewSectionReader(j.f, journalHeaderLen, body), 1<<20), j.pieceCount,
			func(first uint32, cnt int, hs []byte) {
				for k := 0; k < cnt; k++ {
					p := int(first) + k - base
					if p < 0 || p >= n {
						continue
					}
					// Same rule as replay: a hash, once seen, stays; a
					// no-hash claim never clears it.
					if hs != nil {
						kind[p] = RecordRun
						copy(sums[p][:], hs[32*k:32*k+32])
					} else if kind[p] == 0 {
						kind[p] = RecordRunNoHash
					}
				}
			})
		if off != body {
			// Every byte up to j.size is a record we appended (a torn tail
			// is cut at open), so this means the file changed under us.
			return fmt.Errorf("journal holds %d bytes of records but only %d replay", body, off)
		}
		for i := 0; i < n; {
			k := kind[i]
			if k == 0 {
				i++
				continue
			}
			e := i + 1
			for e < n && e-i < journalRunMax && kind[e] == k {
				e++
			}
			rec = appendRun(rec[:0], k, uint32(base+i), sums[i:e], e-i)
			if _, err := w.Write(rec); err != nil {
				return err
			}
			size += int64(len(rec))
			i = e
		}
		hookCompact("segment")
	}
	if err := w.Flush(); err != nil {
		return err
	}
	hookCompact("written")
	if err := datasync(tf); err != nil {
		return err
	}
	hookCompact("synced")

	// Windows cannot rename over a file that is open: close the old handle
	// first and reopen it if the rename fails.
	if runtime.GOOS == "windows" {
		_ = j.f.Close()
		if err := os.Rename(tmpPath, j.path); err != nil {
			f, oerr := os.OpenFile(j.path, os.O_RDWR, 0)
			if oerr != nil {
				j.f = nil
				j.broken = true
				return fmt.Errorf("%w (and reopening the journal failed: %v)", err, oerr)
			}
			j.f = f
			return err
		}
	} else if err := os.Rename(tmpPath, j.path); err != nil {
		return err
	}
	hookCompact("renamed")
	old := j.f
	j.f, j.size, j.compactBase = tf, size, size
	swapped = true
	if runtime.GOOS != "windows" {
		_ = old.Close()
	}
	if err := syncDir(dir); err != nil {
		// The snapshot is in place and synced; only the rename's
		// durability is uncertain, and either name holds a complete journal.
		return err
	}
	hookCompact("done")
	return nil
}

// SetCompactMinSizeForTesting lowers the compaction threshold for tests in
// other packages and returns a function that restores it.
func SetCompactMinSizeForTesting(n int64) (restore func()) {
	old := compactMinSize
	compactMinSize = n
	return func() { compactMinSize = old }
}
