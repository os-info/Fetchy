package sender

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
)

// Source hash state: what lets a resume finish the whole-file --digest
// without reading the already-sent source again.
//
// While a file is streamed, its bytes are fed in order to a FileHasher. At
// every piece boundary the hasher is frozen (hash.HasherState, a few hundred
// bytes) and, at most once per snapshotInterval and when the stream stops,
// written to <StateDir>/<key>.json. Each piece's SHA-256 is written to
// <key>.pieces (32 bytes per piece). A later Send of the same file (same
// absolute path, size, mtime, piece size, algorithms: the key) restores the
// hasher and continues from where it stopped. It reads only what it must send
// plus, at most, the bytes hashed after the last saved snapshot. Pieces it
// re-reads inside the hashed region are checked against the saved piece
// hashes, so a source that changed under the same mtime fails instead of
// producing a digest of mixed content.
//
// The state is a function of the source alone, not of the receiver, so it
// stays valid whatever the destination holds. It is deleted when the Send
// finishes. Within one Send a memory copy is kept too, so a redial works
// even when the state directory cannot be written, and for reader sources
// (stdin, acquisition streams), which are never persisted.

// snapshotInterval bounds how often the hasher state is written to disk.
// Tests shorten it.
var snapshotInterval = time.Second

// sourceStateMaxAge is how long an untouched source hash state is kept. A
// send that finishes deletes its own; this removes what abandoned sends, and
// sources changed mid-transfer (a new key), leave behind.
var sourceStateMaxAge = 30 * 24 * time.Hour

// errSourceChanged reports that re-read source bytes no longer match the
// piece hashes saved with the hash state.
var errSourceChanged = errors.New("source changed since its saved hash state")

const srcStateVersion = 1

type srcStateFile struct {
	Version   int              `json:"version"`
	Path      string           `json:"path"`
	Size      int64            `json:"size"`
	ModTimeNS int64            `json:"mod_time_ns"`
	PieceSize int64            `json:"piece_size"`
	Hasher    hash.HasherState `json:"hasher"`
}

// srcIdent names the source of the file streamReader is about to read.
type srcIdent struct {
	key     string
	persist bool
	file    srcStateFile // identity fields only
}

func (s *Sender) sourceStateDir() string {
	if s.config.StateDir != "" {
		return s.config.StateDir
	}
	d, err := os.UserCacheDir()
	if err != nil || d == "" {
		return ""
	}
	return filepath.Join(d, "fetchy", "source-state")
}

// fileSourceIdent identifies an on-disk source for persisted hash state.
func (s *Sender) fileSourceIdent(path string, pieceSize int64) *srcIdent {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil
	}
	st, err := os.Stat(abs)
	if err != nil || !st.Mode().IsRegular() {
		return nil
	}
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "fetchy-source-v%d\n%s\n%d\n%d\n%d\n%s\n", srcStateVersion, abs, st.Size(),
		st.ModTime().UnixNano(), pieceSize, strings.Join(s.config.DigestAlgos, ","))
	return &srcIdent{
		key:     hex.EncodeToString(h.Sum(nil)),
		persist: true,
		file: srcStateFile{Version: srcStateVersion, Path: abs, Size: st.Size(),
			ModTimeNS: st.ModTime().UnixNano(), PieceSize: pieceSize},
	}
}

func memSourceIdent(name string) *srcIdent {
	return &srcIdent{key: "mem:" + name}
}

func (s *Sender) resetSourceState() {
	s.srcMu.Lock()
	s.srcMem = nil
	s.srcMu.Unlock()
}

func (s *Sender) memSourceState(key string) (hash.HasherState, bool) {
	s.srcMu.Lock()
	defer s.srcMu.Unlock()
	st, ok := s.srcMem[key]
	return st, ok
}

func (s *Sender) keepSourceState(key string, st hash.HasherState) {
	s.srcMu.Lock()
	if s.srcMem == nil {
		s.srcMem = make(map[string]hash.HasherState)
	}
	s.srcMem[key] = st
	s.srcMu.Unlock()
}

// srcHash is the running whole-file hash of one source file.
type srcHash struct {
	s         *Sender
	id        *srcIdent
	dir       string // "" ⇒ memory only
	h         *hash.FileHasher
	restored  int64 // bytes covered by the state this run started from
	pieceSize int64
	pieces    *os.File
	last      *hash.HasherState // newest piece-boundary state
	saved     int64             // bytes covered by the newest state on disk
	lastSave  time.Time
}

func (s *Sender) openSrcHash(id *srcIdent, size, pieceSize int64) (*srcHash, error) {
	algos := s.config.DigestAlgos
	sh := &srcHash{s: s, id: id, pieceSize: pieceSize}
	if id.persist {
		sh.dir = s.sourceStateDir()
	}
	valid := func(st hash.HasherState) bool {
		return st.Bytes <= size && (st.Bytes == size || (pieceSize > 0 && st.Bytes%pieceSize == 0))
	}
	var restored *hash.HasherState
	if st, ok := s.memSourceState(id.key); ok && valid(st) {
		restored = &st
	}
	if sh.dir != "" {
		if err := os.MkdirAll(sh.dir, 0o700); err != nil {
			sh.warn(err)
			sh.dir = ""
		}
	}
	if sh.dir != "" {
		if st, ok := sh.loadDisk(size); ok && valid(st) && (restored == nil || st.Bytes > restored.Bytes) {
			restored = &st
		}
		f, err := os.OpenFile(sh.path(".pieces"), os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			sh.warn(err)
		} else {
			sh.pieces = f
		}
	}
	if restored != nil {
		h, err := hash.RestoreFileHasher(algos, *restored)
		if err == nil {
			sh.h = h
			sh.restored = restored.Bytes
			sh.saved = restored.Bytes
			sh.last = restored
		}
	}
	if sh.h == nil {
		h, err := hash.NewFileHasher(algos)
		if err != nil {
			sh.close()
			return nil, err
		}
		sh.h = h
	}
	return sh, nil
}

func (sh *srcHash) warn(err error) {
	if sh.s.config.OnStatus != nil {
		sh.s.config.OnStatus(fmt.Sprintf("source hash state not saved: %v", err))
	}
}

func (sh *srcHash) path(ext string) string { return filepath.Join(sh.dir, sh.id.key+ext) }

func (sh *srcHash) loadDisk(size int64) (hash.HasherState, bool) {
	raw, err := os.ReadFile(sh.path(".json"))
	if err != nil {
		return hash.HasherState{}, false
	}
	var f srcStateFile
	if json.Unmarshal(raw, &f) != nil {
		return hash.HasherState{}, false
	}
	want := sh.id.file
	if f.Version != srcStateVersion || f.Path != want.Path || f.Size != want.Size || f.Size != size ||
		f.ModTimeNS != want.ModTimeNS || f.PieceSize != want.PieceSize {
		return hash.HasherState{}, false
	}
	return f.Hasher, true
}

// feed hashes the block at file offset off. Bytes already covered are
// skipped; a gap (bytes the hasher never saw) is a bug and stops the digest.
func (sh *srcHash) feed(off int64, data []byte) error {
	n := sh.h.Bytes()
	end := off + int64(len(data))
	switch {
	case end <= n:
		return nil
	case off > n:
		return fmt.Errorf("source hash: gap at %d (hashed %d)", off, n)
	}
	_, err := sh.h.Write(data[n-off:])
	return err
}

// piece records file piece idx ([start,end), SHA-256 sum). Inside the region
// the run started with, it checks sum against the saved piece hash; past it,
// it saves sum. At a hashed piece boundary it freezes the hasher.
func (sh *srcHash) piece(idx int64, start, end int64, sum [32]byte) error {
	if end <= sh.restored {
		if sh.pieces != nil {
			var saved [32]byte
			if n, err := sh.pieces.ReadAt(saved[:], idx*32); err == nil && n == 32 && saved != ([32]byte{}) && saved != sum {
				sh.discard()
				return fmt.Errorf("%w: %s piece %d (offset %d); send again to hash it from the start",
					errSourceChanged, sh.id.file.Path, idx, start)
			}
		}
	} else if sh.pieces != nil {
		if _, err := sh.pieces.WriteAt(sum[:], idx*32); err != nil {
			sh.warn(err)
			_ = sh.pieces.Close()
			sh.pieces = nil
		}
	}
	if sh.h.Bytes() == end {
		st, err := sh.h.State()
		if err != nil {
			return err
		}
		sh.last = &st
		sh.s.keepSourceState(sh.id.key, st)
		if time.Since(sh.lastSave) >= snapshotInterval {
			sh.save()
		}
	}
	return nil
}

// save writes the newest boundary state to disk (temp file + rename).
func (sh *srcHash) save() {
	if sh.dir == "" || sh.last == nil || sh.last.Bytes == sh.saved {
		return
	}
	f := sh.id.file
	f.Hasher = *sh.last
	data, err := json.Marshal(f)
	if err == nil {
		err = writeFileAtomic(sh.dir, sh.path(".json"), data)
	}
	if err != nil {
		sh.warn(err)
		sh.dir = ""
		return
	}
	sh.saved = sh.last.Bytes
	sh.lastSave = time.Now()
}

// finish returns the whole-file digest; the hasher must cover size bytes.
func (sh *srcHash) finish(name string, size int64) (hash.FileDigest, bool) {
	if sh.h.Bytes() != size {
		return hash.FileDigest{}, false
	}
	if st, err := sh.h.State(); err == nil {
		sh.last = &st
		sh.s.keepSourceState(sh.id.key, st)
		sh.save()
	}
	d := sh.h.Finish()
	d.Path = name
	d.Bytes = size
	return d, true
}

func (sh *srcHash) discard() {
	sh.s.srcMu.Lock()
	delete(sh.s.srcMem, sh.id.key)
	sh.s.srcMu.Unlock()
	if sh.dir != "" {
		_ = os.Remove(sh.path(".json"))
		_ = os.Remove(sh.path(".pieces"))
		sh.dir = ""
	}
	sh.last = nil
}

// close saves the newest boundary state (a cancelled or failed stream
// resumes from it) and closes the piece-hash file.
func (sh *srcHash) close() {
	sh.save()
	if sh.pieces != nil {
		_ = sh.pieces.Close()
		sh.pieces = nil
	}
}

// forgetSourceState deletes the persisted state of a finished file.
func (s *Sender) forgetSourceState(id *srcIdent) {
	if id == nil || !id.persist {
		return
	}
	dir := s.sourceStateDir()
	if dir == "" {
		return
	}
	_ = os.Remove(filepath.Join(dir, id.key+".json"))
	_ = os.Remove(filepath.Join(dir, id.key+".pieces"))
}

// pruneSourceState removes source hash states not touched for maxAge: both
// files of a key go together, judged by the newer of the two, plus stray
// temp files. Best effort: errors are ignored and never fail a send.
func pruneSourceState(dir string, maxAge time.Duration, now time.Time) {
	if dir == "" || maxAge <= 0 {
		return
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	newest := make(map[string]time.Time)
	files := make(map[string][]string)
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		name := e.Name()
		key := ""
		switch {
		case strings.HasPrefix(name, ".src-") && strings.HasSuffix(name, ".tmp"):
			key = name
		case strings.HasSuffix(name, ".json"):
			key = strings.TrimSuffix(name, ".json")
		case strings.HasSuffix(name, ".pieces"):
			key = strings.TrimSuffix(name, ".pieces")
		default:
			continue // not ours
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if t := info.ModTime(); t.After(newest[key]) {
			newest[key] = t
		}
		files[key] = append(files[key], name)
	}
	for key, t := range newest {
		if now.Sub(t) < maxAge {
			continue
		}
		for _, name := range files[key] {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

// pruneSourceStateOnce runs pruneSourceState for the state directory at the
// first --digest send of this Sender.
func (s *Sender) pruneSourceStateOnce() {
	if len(s.config.DigestAlgos) == 0 {
		return
	}
	s.pruneOnce.Do(func() {
		pruneSourceState(s.sourceStateDir(), sourceStateMaxAge, time.Now())
	})
}

func writeFileAtomic(dir, dest string, data []byte) error {
	f, err := os.CreateTemp(dir, ".src-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
