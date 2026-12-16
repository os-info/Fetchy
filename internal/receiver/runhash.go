package receiver

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"os"
	"slices"
	"sort"
	"sync"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/state"
)

// Running destination hash (receive --running-hash, off by default).
//
// The whole-file dest digest is normally one full read of every file after
// the last piece lands. With a running hash the receiver hashes each file
// while it arrives, over its verified in-order prefix, and at completion
// only finishes what is left. The digest is still compared with the
// sender's independent source digest exactly as before.
//
// Why the result is the same as a full re-read:
//
//   - Every byte fed to the hasher is read back from the dest file (never
//     taken from the network buffer), in file order, after its piece
//     matched the sender's SHA-256 in handleHash, and the re-read bytes must
//     match that SHA-256 again before they are hashed.
//   - A write into a range the hasher has already read (a duplicate or late
//     block) invalidates the file. Writers hold the file's read lock while
//     they write and the hasher holds the write lock while it reads, so a
//     write either lands before the read (and the re-read check sees it) or
//     after it (and is seen as a write into a hashed range).
//   - A file that had any piece on disk before this session started (a
//     resume) is never run: the state is in memory only, so after a crash
//     or a new session it is gone, and those files get the one full final
//     hash (Ard's ruling: verify pieces as they arrive, one final full hash
//     at the end, never rehash the source).
//   - At completion a file uses the running result only if every byte from
//     0 to its size was hashed that way, nothing invalidated it, the
//     algorithms equal the source digest's and the file still has its
//     expected size. Anything else falls back to the full final read.

// runningHashMinSize is the smallest file that gets a running hash. Small
// files cost almost nothing to hash at the end (and are hashed in
// parallel), so they are not worth the bookkeeping. A variable for tests.
var runningHashMinSize int64 = 16 << 20

type runFile struct {
	// mu: writers into this file hold RLock around the write; the hasher
	// holds Lock around its read (see the comment at the top).
	mu         sync.RWMutex
	claimed    int64 // bytes the hasher has read; written under mu (Lock)
	size       int64
	firstPiece uint32
	h          *hash.FileHasher // nil until the first byte
	hashed     int64
	invalid    string // why the running result can't be used ("" = valid)
	result     *hash.FileDigest
}

type runningHash struct {
	s     *v2Session
	algos []string
	files map[int]*runFile // manifest file index -> state; only tracked files

	mu     sync.Mutex // guards ready, invalid/hashed/h/result, closed
	ready  *state.Bitfield
	closed bool
	kick   chan struct{}
	stop   chan struct{}
	exited chan struct{}
	buf    []byte

	// Stats for the status line and the tests.
	bytesRunning int64
}

// newRunningHash returns nil when the transfer has no source digests or no
// file qualifies. have is the have-map at session start.
func newRunningHash(s *v2Session, m *manifest.Manifest, have *state.Bitfield) *runningHash {
	if m == nil || len(m.DigestAlgos) == 0 || m.PieceSize <= 0 {
		return nil
	}
	algos := append([]string(nil), m.DigestAlgos...)
	sort.Strings(algos)
	if _, err := hash.NewFileHasher(algos); err != nil {
		return nil
	}
	rh := &runningHash{s: s, algos: algos, files: map[int]*runFile{},
		ready: state.NewBitfield(m.TotalPieces),
		kick:  make(chan struct{}, 1), stop: make(chan struct{}), exited: make(chan struct{})}
	for i := range m.Files {
		f := &m.Files[i]
		if f.IsDir || f.Size < runningHashMinSize {
			continue
		}
		first, ok := m.GlobalPiece(i, 0)
		if !ok {
			continue
		}
		pc := int64(f.PieceCount)
		if pc == 0 {
			pc = int64(manifest.PieceCountFor(f.Size, m.PieceSize))
		}
		resumed := false
		for p := int64(0); p < pc; p++ {
			if have != nil && have.Has(first+uint32(p)) {
				resumed = true // pieces on disk from before: full final hash
				break
			}
		}
		if !resumed {
			rh.files[i] = &runFile{size: f.Size, firstPiece: first}
		}
	}
	if len(rh.files) == 0 {
		return nil
	}
	go rh.loop()
	return rh
}

func (rh *runningHash) file(fileIndex int) *runFile {
	if rh == nil {
		return nil
	}
	return rh.files[fileIndex]
}

// write runs w (a write of n bytes at off into fileIndex) under the file's
// read lock and invalidates the file if the range was already hashed.
func (rh *runningHash) write(fileIndex int, off int64, n int, w func() error) error {
	rf := rh.file(fileIndex)
	if rf == nil {
		return w()
	}
	rf.mu.RLock()
	err := w()
	if off < rf.claimed {
		rh.invalidate(fileIndex, fmt.Sprintf("bytes at %d rewritten after they were hashed", off))
	}
	rf.mu.RUnlock()
	return err
}

// verified records that piece (of fileIndex) matched its SHA-256 and wakes
// the hasher.
func (rh *runningHash) verified(fileIndex int, piece uint32) {
	if rh.file(fileIndex) == nil {
		return
	}
	rh.mu.Lock()
	if !rh.closed {
		rh.ready.Set(piece)
	}
	rh.mu.Unlock()
	select {
	case rh.kick <- struct{}{}:
	default:
	}
}

func (rh *runningHash) invalidate(fileIndex int, why string) {
	rf := rh.file(fileIndex)
	if rf == nil {
		return
	}
	rh.mu.Lock()
	if rf.invalid == "" {
		rf.invalid = why
	}
	rh.mu.Unlock()
}

func (rh *runningHash) loop() {
	defer close(rh.exited)
	for {
		select {
		case <-rh.stop:
			return
		case <-rh.kick:
			rh.advanceAll()
		}
	}
}

func (rh *runningHash) sortedFiles() []int {
	idx := make([]int, 0, len(rh.files))
	for i := range rh.files {
		idx = append(idx, i)
	}
	slices.Sort(idx)
	return idx
}

func (rh *runningHash) advanceAll() {
	for _, i := range rh.sortedFiles() {
		rh.advance(i)
	}
}

// advance hashes fileIndex's prefix forward over pieces verified this
// session. Only the loop goroutine, or finish after the loop exited, calls it.
func (rh *runningHash) advance(fileIndex int) {
	rf := rh.files[fileIndex]
	m := rh.s.m
	for {
		rh.mu.Lock()
		if rf.invalid != "" || rf.hashed >= rf.size {
			rh.mu.Unlock()
			return
		}
		piece := rf.firstPiece + uint32(rf.hashed/m.PieceSize)
		if !rh.ready.Has(piece) {
			rh.mu.Unlock()
			return
		}
		rh.mu.Unlock()
		fi, off, n, ok := m.PieceSpan(piece)
		if !ok || fi != fileIndex || off != rf.hashed || n <= 0 {
			rh.invalidate(fileIndex, fmt.Sprintf("piece %d does not line up with the hashed prefix", piece))
			return
		}
		if int64(cap(rh.buf)) < n {
			rh.buf = make([]byte, n)
		}
		buf := rh.buf[:n]
		rf.mu.Lock()
		got, err := rh.s.writer.ReadAt(fileIndex, off, buf)
		rf.claimed = off + n
		rf.mu.Unlock()
		if err != nil || int64(got) != n {
			rh.invalidate(fileIndex, fmt.Sprintf("re-read of piece %d failed: %v", piece, err))
			return
		}
		sum := sha256.Sum256(buf)
		rh.s.mu.Lock()
		want := rh.s.hashes[piece]
		rh.s.mu.Unlock()
		if subtle.ConstantTimeCompare(sum[:], want[:]) != 1 {
			rh.invalidate(fileIndex, fmt.Sprintf("piece %d changed on disk after it was verified", piece))
			return
		}
		rh.mu.Lock()
		if rf.h == nil {
			rf.h, _ = hash.NewFileHasher(rh.algos) // algos checked in newRunningHash
		}
		_, _ = rf.h.Write(buf)
		rf.hashed += n
		rh.bytesRunning += n
		rh.mu.Unlock()
	}
}

// finish stops the background hasher, hashes whatever verified prefix is
// left, and returns a digest for each file whose running result is valid
// and complete for exactly algos. Other files are absent from the map and
// get the full final read. destPath gives a file's path for the size check.
func (rh *runningHash) finish(algosFor func(fileIndex int) []string, destPath func(fileIndex int) string) map[int]hash.FileDigest {
	if rh == nil {
		return nil
	}
	rh.mu.Lock()
	already := rh.closed
	rh.closed = true
	rh.mu.Unlock()
	if !already {
		close(rh.stop)
	}
	<-rh.exited
	out := map[int]hash.FileDigest{}
	for _, i := range rh.sortedFiles() {
		rf := rh.files[i]
		rh.advance(i)
		rh.mu.Lock()
		if rf.result == nil && rf.invalid == "" && rf.hashed == rf.size && rf.h != nil &&
			slices.Equal(algosFor(i), rh.algos) {
			if info, err := os.Stat(destPath(i)); err == nil && info.Size() == rf.size {
				d := rf.h.Finish()
				d.Running = true
				rf.result = &d
			}
		}
		if rf.result != nil {
			out[i] = *rf.result
		}
		rh.mu.Unlock()
	}
	return out
}

// close stops the background hasher (session ended without completing).
func (rh *runningHash) close() {
	if rh == nil {
		return
	}
	rh.mu.Lock()
	already := rh.closed
	rh.closed = true
	rh.mu.Unlock()
	if !already {
		close(rh.stop)
	}
	<-rh.exited
}
