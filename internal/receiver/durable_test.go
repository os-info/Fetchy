package receiver

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/state"
)

// jsFixture is a destination with a real resume journal, written the way a
// session writes it (piece frames, then the hash frame).
type jsFixture struct {
	dir    string
	m      *manifest.Manifest
	data   [][]byte
	mu     sync.Mutex
	status []string
}

func newJSFixture(t *testing.T, pieceSize int64, sizes ...int64) *jsFixture {
	t.Helper()
	f := &jsFixture{dir: t.TempDir()}
	f.m = manifest.NewManifest()
	f.m.PieceSize, f.m.BlockSize = pieceSize, pieceSize/4
	for i, sz := range sizes {
		b := make([]byte, sz)
		rand.Read(b)
		f.data = append(f.data, b)
		f.m.AddFile(manifest.FileMeta{Path: fmt.Sprintf("f%d.bin", i), Size: sz, Mode: 0o644, ModTime: time.Now()})
	}
	return f
}

func (f *jsFixture) statuses() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.status, "\n")
}

// open starts a session the way receiveV2 does: openResume, then a
// committer over a fresh writer.
func (f *jsFixture) open(t *testing.T) *v2Session {
	t.Helper()
	r := &Receiver{}
	r.config.OnStatus = func(msg string) { f.mu.Lock(); f.status = append(f.status, msg); f.mu.Unlock() }
	store, err := state.NewStore(f.dir, state.ResumeKey(f.m), f.m.TotalPieces, f.m.PieceSize)
	if err != nil {
		t.Fatal(err)
	}
	hashes := make([][32]byte, f.m.TotalPieces)
	j, have, err := r.openResume(store, f.m, hashes, f.dir)
	if err != nil {
		t.Fatal(err)
	}
	w := NewChunkWriter(f.dir, f.m)
	s := &v2Session{r: r, m: f.m, outDir: f.dir, have: have, hashes: hashes, writer: w, done: make(chan struct{})}
	s.commit = newPieceCommitter(w, j, func(err error) { s.finish(err) })
	return s
}

// crash ends a session like kill -9: nothing queued is flushed, files and
// journal are just closed (the page cache, like a killed process's, keeps
// what was written).
func crash(s *v2Session) {
	c := s.commit
	close(c.stop)
	<-c.stopped
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	_ = c.j.Close()
	s.writer.mu.Lock()
	for _, df := range s.writer.files {
		_ = df.f.Close()
	}
	s.writer.files = map[int]*destFile{}
	s.writer.closed = true
	s.writer.mu.Unlock()
}

func closeSession(t *testing.T, s *v2Session) error {
	t.Helper()
	err := s.commit.close()
	_ = s.writer.Finalize()
	return err
}

func (f *jsFixture) span(p uint32) (int, []byte) {
	fi, off, n, _ := f.m.PieceSpan(p)
	return fi, f.data[fi][off : off+n]
}

func (f *jsFixture) write(t *testing.T, s *v2Session, p uint32) error {
	t.Helper()
	_, b := f.span(p)
	bs := int(f.m.BlockSize)
	for o := 0; o < len(b); o += bs {
		end := o + bs
		if end > len(b) {
			end = len(b)
		}
		if err := s.handlePiece(protocol.EncodePiece(p, uint32(o), uint32(end-o), b[o:end])); err != nil {
			return err
		}
	}
	return nil
}

func (f *jsFixture) verify(t *testing.T, s *v2Session, p uint32) error {
	t.Helper()
	_, b := f.span(p)
	return s.handleHash(sniFramer{}, protocol.EncodeHash(p, sha256.Sum256(b)))
}

func (f *jsFixture) deliver(t *testing.T, s *v2Session, pieces ...uint32) {
	t.Helper()
	for _, p := range pieces {
		if err := f.write(t, s, p); err != nil {
			t.Fatalf("write piece %d: %v", p, err)
		}
		if err := f.verify(t, s, p); err != nil {
			t.Fatalf("verify piece %d: %v", p, err)
		}
	}
}

func haveList(b *state.Bitfield) []int {
	var out []int
	for i := 0; i < b.N(); i++ {
		if b.Has(uint32(i)) {
			out = append(out, i)
		}
	}
	return out
}

func slowCommits(t *testing.T) {
	old := commitInterval
	commitInterval = time.Hour
	t.Cleanup(func() { commitInterval = old })
}

// A crash after a piece is written and verified but before its batch is
// journaled: the next run does not claim it, the sender's hash frame
// re-checks just that piece from disk (no resend, no full rehash), and the
// journal then holds every piece.
func TestJournal_CrashBetweenDataAndRecord(t *testing.T) {
	slowCommits(t)
	f := newJSFixture(t, 64<<10, 4*64<<10)
	s := f.open(t)
	f.deliver(t, s, 0, 1)
	if err := s.commit.flush(); err != nil {
		t.Fatal(err)
	}
	f.deliver(t, s, 2, 3) // verified, acknowledged, not yet durable
	crash(s)

	// A torn record from the crash, too.
	jp := filepath.Join(f.dir, ".fetchy-state", state.ResumeKey(f.m)+".journal")
	jf, _ := os.OpenFile(jp, os.O_WRONLY|os.O_APPEND, 0)
	_, _ = jf.Write([]byte{0, 0, 0, 37, 1, 2})
	_ = jf.Close()

	s2 := f.open(t)
	if got := haveList(s2.have); fmt.Sprint(got) != "[0 1]" {
		t.Fatalf("resumed have = %v, want [0 1]", got)
	}
	if !strings.Contains(f.statuses(), "torn") {
		t.Fatalf("torn tail not reported: %q", f.statuses())
	}
	// The sender probes 2 and 3 with their hashes: matched from disk.
	s2.writer.writeHook = func(int, int64, int) error { t.Fatal("piece resent"); return nil }
	for _, p := range []uint32{2, 3} {
		if err := f.verify(t, s2, p); err != nil {
			t.Fatal(err)
		}
	}
	if !s2.have.Full() {
		t.Fatalf("have after probes = %v", haveList(s2.have))
	}
	if err := closeSession(t, s2); err != nil {
		t.Fatal(err)
	}
	s3 := f.open(t)
	defer func() { _ = closeSession(t, s3) }()
	if !s3.have.Full() {
		t.Fatalf("journal after probes = %v", haveList(s3.have))
	}
	got, _ := os.ReadFile(filepath.Join(f.dir, "f0.bin"))
	if !bytes.Equal(got, f.data[0]) {
		t.Fatal("dest content differs")
	}
}

// The batch syncs the data before the journal gains a record; a failed data
// sync journals nothing, fails the session and refuses later pieces.
func TestJournal_DataSyncedBeforeRecord(t *testing.T) {
	slowCommits(t)
	f := newJSFixture(t, 64<<10, 4*64<<10)
	s := f.open(t)
	var sizeAtSync int64 = -1
	before := s.commit.j.Size()
	s.writer.syncHook = func(int) error { sizeAtSync = s.commit.j.Size(); return nil }
	f.deliver(t, s, 0)
	if err := s.commit.flush(); err != nil {
		t.Fatal(err)
	}
	if sizeAtSync != before || s.commit.j.Size() <= before {
		t.Fatalf("journal size at data sync %d (before %d, after %d): record written before data was durable", sizeAtSync, before, s.commit.j.Size())
	}

	s.writer.syncHook = func(int) error { return syscall.EIO }
	f.deliver(t, s, 1)
	size := s.commit.j.Size()
	if err := s.commit.flush(); err == nil || !errors.Is(err, syscall.EIO) {
		t.Fatalf("flush with failed data sync = %v", err)
	}
	if s.commit.j.Size() != size {
		t.Fatal("journal grew after a failed data sync")
	}
	if err := f.write(t, s, 2); err != nil {
		t.Fatal(err)
	}
	if err := f.verify(t, s, 2); err == nil {
		t.Fatal("piece accepted after a failed sync")
	}
	crash(s)
	s2 := f.open(t)
	defer func() { _ = closeSession(t, s2) }()
	if got := haveList(s2.have); fmt.Sprint(got) != "[0]" {
		t.Fatalf("resumed have = %v, want [0]", got)
	}
}

// The background batch loop reports a failed sync and ends the session.
func TestJournal_BackgroundFailureEndsSession(t *testing.T) {
	old := commitInterval
	commitInterval = 10 * time.Millisecond
	defer func() { commitInterval = old }()
	f := newJSFixture(t, 64<<10, 64<<10)
	s := f.open(t)
	s.writer.syncHook = func(int) error { return syscall.EIO }
	f.deliver(t, s, 0)
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		t.Fatal("session not ended by the failed batch")
	}
	if s.result == nil || !errors.Is(s.result, syscall.EIO) {
		t.Fatalf("result = %v", s.result)
	}
	crash(s)
}

// Verified-but-not-durable bytes are capped: handleHash waits for the batch.
func TestJournal_PendingBytesBounded(t *testing.T) {
	slowCommits(t)
	oldMax, oldBytes := commitMaxBytes, commitBytes
	commitMaxBytes, commitBytes = 2*64<<10, 1<<40
	defer func() { commitMaxBytes, commitBytes = oldMax, oldBytes }()
	f := newJSFixture(t, 64<<10, 4*64<<10)
	s := f.open(t)
	defer func() { _ = closeSession(t, s) }()
	release := make(chan struct{})
	s.writer.syncHook = func(int) error { <-release; return nil }
	f.deliver(t, s, 0, 1)
	if err := f.write(t, s, 2); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- f.verify(t, s, 2) }()
	select {
	case err := <-done:
		t.Fatalf("third piece queued beyond the cap without a batch (err %v)", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waiting piece not released by the batch")
	}
}

// fallocate reserves the space up front: a full disk fails the file before
// any of its pieces is written, and the pieces already journaled survive.
func TestJournal_DiskFullOnPreallocate(t *testing.T) {
	slowCommits(t)
	f := newJSFixture(t, 64<<10, 2*64<<10, 2*64<<10)
	s := f.open(t)
	f.deliver(t, s, 0, 1)
	old := preallocateFile
	preallocateFile = func(fh *os.File, size int64) error {
		if strings.HasSuffix(fh.Name(), "f1.bin") {
			return syscall.ENOSPC
		}
		return old(fh, size)
	}
	err := f.write(t, s, 2)
	preallocateFile = old
	if err == nil || !strings.Contains(err.Error(), "not enough disk space") || !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("write on full disk = %v", err)
	}
	s.save() // the serve loop's error path
	s.finish(err)
	if cerr := closeSession(t, s); cerr != nil {
		t.Fatalf("close after disk full: %v", cerr)
	}

	s2 := f.open(t)
	if got := haveList(s2.have); fmt.Sprint(got) != "[0 1]" {
		t.Fatalf("resumed have = %v, want [0 1]", got)
	}
	f.deliver(t, s2, 2, 3)
	if err := closeSession(t, s2); err != nil {
		t.Fatal(err)
	}
	for i := range f.data {
		got, _ := os.ReadFile(filepath.Join(f.dir, fmt.Sprintf("f%d.bin", i)))
		if !bytes.Equal(got, f.data[i]) {
			t.Fatalf("file %d differs after resume", i)
		}
	}
}

// Without fallocate (some filesystems) ENOSPC arrives on a write: the
// verified pieces before it are made durable by the error path.
func TestJournal_DiskFullOnWrite(t *testing.T) {
	slowCommits(t)
	f := newJSFixture(t, 64<<10, 4*64<<10)
	s := f.open(t)
	f.deliver(t, s, 0, 1) // queued, not flushed
	s.writer.writeHook = func(_ int, off int64, _ int) error {
		if off >= 2*64<<10 {
			return syscall.ENOSPC
		}
		return nil
	}
	err := f.write(t, s, 2)
	if err == nil || !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("write = %v", err)
	}
	s.save()
	s.finish(err)
	_ = closeSession(t, s)
	s2 := f.open(t)
	defer func() { _ = closeSession(t, s2) }()
	if got := haveList(s2.have); fmt.Sprint(got) != "[0 1]" {
		t.Fatalf("resumed have = %v, want [0 1]", got)
	}
}

// With a journal, resume trusts it: the destination is not read back, even
// when the older bitfield is gone and piece hashes exist (the case that
// used to re-read and hash every piece).
func TestJournal_ResumeDoesNotRehash(t *testing.T) {
	slowCommits(t)
	f := newJSFixture(t, 64<<10, 8*64<<10)
	s := f.open(t)
	f.deliver(t, s, 0, 1, 2, 3, 4, 5, 6, 7)
	if err := closeSession(t, s); err != nil {
		t.Fatal(err)
	}
	// Older state that would force a full reconstruct: hashes, no bitfield.
	store, _ := state.NewStore(f.dir, state.ResumeKey(f.m), f.m.TotalPieces, f.m.PieceSize)
	for p := 0; p < f.m.TotalPieces; p++ {
		_, b := f.span(uint32(p))
		_ = store.SaveHash(uint32(p), sha256.Sum256(b))
	}
	// Garble the dest: a re-read would now drop every piece.
	if err := os.WriteFile(filepath.Join(f.dir, "f0.bin"), make([]byte, 8*64<<10), 0o644); err != nil {
		t.Fatal(err)
	}
	s2 := f.open(t)
	defer func() { _ = closeSession(t, s2) }()
	if !s2.have.Full() {
		t.Fatalf("have = %v: the dest was re-read", haveList(s2.have))
	}
	for p := 0; p < f.m.TotalPieces; p++ {
		_, b := f.span(uint32(p))
		if s2.hashes[p] != sha256.Sum256(b) {
			t.Fatalf("piece %d hash not from the journal", p)
		}
	}
	if st := f.statuses(); strings.Contains(st, "erif") {
		t.Fatalf("resume verified dest: %q", st)
	}
}

// Older bitfield, sidecar and hash files migrate into the journal once.
func TestJournal_MigratesLegacyState(t *testing.T) {
	f := newJSFixture(t, 64<<10, 4*64<<10)
	// Pieces 0-2 on disk; piece 3 never arrived (zeros), though its hash
	// was saved: the old restore re-checks it and finds no match.
	onDisk := append([]byte(nil), f.data[0]...)
	copy(onDisk[3*64<<10:], make([]byte, 64<<10))
	if err := os.WriteFile(filepath.Join(f.dir, "f0.bin"), onDisk, 0o644); err != nil {
		t.Fatal(err)
	}
	store, _ := state.NewStore(f.dir, state.ResumeKey(f.m), f.m.TotalPieces, f.m.PieceSize)
	bf := state.NewBitfield(f.m.TotalPieces)
	for _, p := range []uint32{0, 1, 2} {
		bf.Set(p)
	}
	for _, p := range []uint32{0, 1} { // piece 2: bit without a saved hash (older versions)
		_, b := f.span(p)
		_ = store.SaveHash(p, sha256.Sum256(b))
	}
	_, b3 := f.span(3)
	_ = store.SaveHash(3, sha256.Sum256(b3)) // hash without a bit, data absent: claims nothing
	if err := store.Save(bf, state.Sidecar{ManifestID: store.ID(), PieceSize: f.m.PieceSize, PieceCount: f.m.TotalPieces, DirtyFromPiece: 3}); err != nil {
		t.Fatal(err)
	}
	s := f.open(t)
	if got := haveList(s.have); fmt.Sprint(got) != "[0 1 2]" {
		t.Fatalf("migrated have = %v", got)
	}
	if s.hashes[2] != ([32]byte{}) || s.hashes[3] != ([32]byte{}) {
		t.Fatal("hash claims beyond the migrated have-bits")
	}
	if !strings.Contains(f.statuses(), "moved 3 pieces") {
		t.Fatalf("status = %q", f.statuses())
	}
	_ = closeSession(t, s)
	for _, ext := range []string{".bitfield", ".sidecar.json", ".hashes"} {
		_ = os.Remove(filepath.Join(f.dir, ".fetchy-state", store.ID()+ext))
	}
	s2 := f.open(t)
	defer func() { _ = closeSession(t, s2) }()
	if got := haveList(s2.have); fmt.Sprint(got) != "[0 1 2]" {
		t.Fatalf("have from journal = %v", got)
	}
	_, b0 := f.span(0)
	if s2.hashes[0] != sha256.Sum256(b0) {
		t.Fatal("migrated hash lost")
	}
}

// Writes from many connections run in parallel with batch syncs (run with
// -race); every byte lands.
func TestChunkWriter_ConcurrentWritesAndSync(t *testing.T) {
	f := newJSFixture(t, 64<<10, 16*64<<10, 16*64<<10)
	w := NewChunkWriter(f.dir, f.m)
	stop := make(chan struct{})
	syncErr := make(chan error, 1)
	go func() {
		for {
			select {
			case <-stop:
				syncErr <- nil
				return
			default:
			}
			if err := w.SyncDirty(); err != nil {
				syncErr <- err
				return
			}
		}
	}()
	var wg sync.WaitGroup
	for p := 0; p < f.m.TotalPieces; p++ {
		wg.Add(1)
		go func(p uint32) {
			defer wg.Done()
			fi, off, n, _ := f.m.PieceSpan(p)
			buf := make([]byte, n)
			if err := w.WriteAt(fi, off, f.data[fi][off:off+n]); err != nil {
				t.Error(err)
			}
			if _, err := w.ReadAt(fi, off, buf); err != nil || !bytes.Equal(buf, f.data[fi][off:off+n]) {
				t.Errorf("read back piece %d: %v", p, err)
			}
		}(uint32(p))
	}
	wg.Wait()
	close(stop)
	if err := <-syncErr; err != nil {
		t.Fatal(err)
	}
	if err := w.Finalize(); err != nil {
		t.Fatal(err)
	}
	for i := range f.data {
		got, _ := os.ReadFile(filepath.Join(f.dir, fmt.Sprintf("f%d.bin", i)))
		if !bytes.Equal(got, f.data[i]) {
			t.Fatalf("file %d differs", i)
		}
	}
}

// A new file's directory entries are synced with the batch, before the
// journal records that point into the file.
func TestChunkWriter_NewDirsSyncedWithBatch(t *testing.T) {
	dir := t.TempDir()
	m := manifest.NewManifest()
	m.PieceSize, m.BlockSize = 64<<10, 16<<10
	m.AddFile(manifest.FileMeta{Path: "case/sub/img.bin", Size: 64 << 10, Mode: 0o644, ModTime: time.Now()})
	w := NewChunkWriter(dir, m)
	defer func() { _ = w.Finalize() }()
	if err := w.WriteAt(0, 0, make([]byte, 16<<10)); err != nil {
		t.Fatal(err)
	}
	w.dirMu.Lock()
	_, sub := w.newDirs[filepath.Join(dir, "case", "sub")]
	_, top := w.newDirs[filepath.Join(dir, "case")]
	_, root := w.newDirs[dir]
	w.dirMu.Unlock()
	if !sub || !top || !root {
		t.Fatalf("new dirs not queued: %v", w.newDirs)
	}
	if err := w.SyncDirty(); err != nil {
		t.Fatal(err)
	}
	if len(w.newDirs) != 0 {
		t.Fatalf("dirs left after sync: %v", w.newDirs)
	}
	// Reopening an existing file queues nothing.
	w2 := NewChunkWriter(dir, m)
	defer func() { _ = w2.Finalize() }()
	if err := w2.WriteAt(0, 0, make([]byte, 16<<10)); err != nil {
		t.Fatal(err)
	}
	if len(w2.newDirs) != 0 {
		t.Fatalf("existing file queued dirs: %v", w2.newDirs)
	}
}
