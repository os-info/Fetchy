package receiver

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/state"
)

type rhFixture struct {
	dir     string
	m       *manifest.Manifest
	data    [][]byte
	sources map[string]hash.FileDigest
}

func smallRunningHash(t *testing.T) {
	old := runningHashMinSize
	runningHashMinSize = 1
	t.Cleanup(func() { runningHashMinSize = old })
}

func newRHFixture(t *testing.T, pieceSize int64, sizes ...int64) *rhFixture {
	t.Helper()
	f := &rhFixture{dir: t.TempDir(), sources: map[string]hash.FileDigest{}}
	f.m = manifest.NewManifest()
	f.m.PieceSize, f.m.BlockSize = pieceSize, pieceSize/4
	f.m.DigestAlgos = []string{hash.AlgoSHA3_256, hash.AlgoSHA256}
	for i, sz := range sizes {
		b := make([]byte, sz)
		_, _ = rand.Read(b)
		f.data = append(f.data, b)
		name := fmt.Sprintf("f%d.bin", i)
		f.m.AddFile(manifest.FileMeta{Path: name, Size: sz, Mode: 0o644, ModTime: time.Now()})
		h, _ := hash.NewFileHasher([]string{hash.AlgoSHA256, hash.AlgoSHA3_256})
		_, _ = h.Write(b)
		d := h.Finish()
		d.Path = name
		f.sources[name] = d
	}
	return f
}

// open starts a session the way receiveV2 does, with --running-hash.
func (f *rhFixture) open(t *testing.T) *v2Session {
	t.Helper()
	r := &Receiver{}
	r.config.RunningHash = true
	store, err := state.NewStore(f.dir, state.ResumeKey(f.m), f.m.TotalPieces, f.m.PieceSize)
	if err != nil {
		t.Fatal(err)
	}
	hashes := make([][32]byte, f.m.TotalPieces)
	journal, have, err := r.openResume(store, f.m, hashes, f.dir)
	if err != nil {
		t.Fatal(err)
	}
	s := &v2Session{r: r, m: f.m, outDir: f.dir, have: have, hashes: hashes,
		writer: NewChunkWriter(f.dir, f.m), done: make(chan struct{})}
	s.commit = newPieceCommitter(s.writer, journal, func(error) {})
	s.run = newRunningHash(s, f.m, have)
	t.Cleanup(func() { s.run.close(); _ = s.commit.close(); _ = s.writer.Finalize() })
	return s
}

func (f *rhFixture) span(p uint32) (int, int64, []byte) {
	fi, off, n, _ := f.m.PieceSpan(p)
	return fi, off, f.data[fi][off : off+n]
}

func (f *rhFixture) deliver(t *testing.T, s *v2Session, pieces ...uint32) {
	t.Helper()
	for _, p := range pieces {
		_, _, b := f.span(p)
		bs := int(f.m.BlockSize)
		for o := 0; o < len(b); o += bs {
			end := min(o+bs, len(b))
			if err := s.handlePiece(protocol.EncodePiece(p, uint32(o), uint32(end-o), b[o:end])); err != nil {
				t.Fatalf("piece %d: %v", p, err)
			}
		}
		if err := s.handleHash(sniFramer{}, protocol.EncodeHash(p, sha256.Sum256(b))); err != nil {
			t.Fatalf("hash %d: %v", p, err)
		}
	}
}

func (f *rhFixture) all() []uint32 {
	ps := make([]uint32, f.m.TotalPieces)
	for i := range ps {
		ps[i] = uint32(i)
	}
	return ps
}

// fullRead is the reference: one full read of the dest file.
func (f *rhFixture) fullRead(t *testing.T, i int) hash.FileDigest {
	t.Helper()
	d, err := hash.HashFile(filepath.Join(f.dir, f.m.Files[i].Path), []string{hash.AlgoSHA256, hash.AlgoSHA3_256})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// checkDigests runs the completion step and checks every file's dest digest
// is byte-identical to a full re-read, and which ones came from the running
// hash.
func (f *rhFixture) checkDigests(t *testing.T, s *v2Session, wantRunning ...bool) {
	t.Helper()
	if err := s.applyDestDigests(f.sources); err != nil {
		t.Fatal(err)
	}
	for i, file := range f.m.Files {
		ref := f.fullRead(t, i)
		got := file.DestDigest
		if got == nil {
			t.Fatalf("%s: no dest digest", file.Path)
		}
		for a, v := range ref.Algos {
			if got.Algos[a] != v {
				t.Fatalf("%s %s: digest %s, full read %s", file.Path, a, got.Algos[a], v)
			}
		}
		if len(got.Algos) != len(ref.Algos) || got.Bytes != ref.Bytes {
			t.Fatalf("%s: digest %+v, full read %+v", file.Path, got, ref)
		}
		if i < len(wantRunning) && got.Running != wantRunning[i] {
			t.Fatalf("%s: running=%v, want %v", file.Path, got.Running, wantRunning[i])
		}
	}
}

func TestRunningHash_InOrderNeedsNoFinalRead(t *testing.T) {
	smallRunningHash(t)
	f := newRHFixture(t, 64<<10, 1<<20, 300<<10+17)
	s := f.open(t)
	f.deliver(t, s, f.all()...)
	f.checkDigests(t, s, true, true)
	if s.run.bytesRunning != 1<<20+300<<10+17 {
		t.Fatalf("running hash read %d bytes", s.run.bytesRunning)
	}
}

// Pieces in random order: the prefix waits, then catches up by re-reading
// verified pieces; the result is still byte-identical.
func TestRunningHash_OutOfOrder(t *testing.T) {
	smallRunningHash(t)
	f := newRHFixture(t, 64<<10, 1<<20+5, 512<<10)
	s := f.open(t)
	ps := f.all()
	mrand.Shuffle(len(ps), func(i, j int) { ps[i], ps[j] = ps[j], ps[i] })
	f.deliver(t, s, ps...)
	f.checkDigests(t, s, true, true)
}

// Four connections delivering at once (run with -race).
func TestRunningHash_ConcurrentConnections(t *testing.T) {
	smallRunningHash(t)
	f := newRHFixture(t, 32<<10, 2<<20, 1<<20+3)
	s := f.open(t)
	var wg sync.WaitGroup
	for c := 0; c < 4; c++ {
		wg.Add(1)
		go func(c int) {
			defer wg.Done()
			for p := c; p < f.m.TotalPieces; p += 4 {
				f.deliver(t, s, uint32(p))
			}
		}(c)
	}
	wg.Wait()
	f.checkDigests(t, s, true, true)
}

// A resume (crash or a new session): files with pieces on disk from before
// get the one full final read; an untouched file can still run.
func TestRunningHash_ResumeFallsBackToFullRead(t *testing.T) {
	smallRunningHash(t)
	f := newRHFixture(t, 64<<10, 1<<20, 1<<20)
	s1 := f.open(t)
	half := f.m.TotalPieces / 4 // part of file 0 only
	f.deliver(t, s1, f.all()[:half]...)
	if err := s1.commit.flush(); err != nil { // the journal batch that reached disk before the crash
		t.Fatal(err)
	}
	_ = s1.commit.close()
	s1.run.close() // crash: running state is memory only
	_ = s1.writer.Finalize()

	s2 := f.open(t)
	if s2.have.Count() != half {
		t.Fatalf("resume have %d, want %d", s2.have.Count(), half)
	}
	f.deliver(t, s2, f.all()[half:]...)
	f.checkDigests(t, s2, false, true)
}

// A write into bytes the hasher already read (a late duplicate block)
// invalidates the file: the full read decides, and here finds the change.
func TestRunningHash_RewriteAfterHashInvalidates(t *testing.T) {
	smallRunningHash(t)
	f := newRHFixture(t, 64<<10, 512<<10)
	s := f.open(t)
	f.deliver(t, s, 0)
	waitHashed(t, s, 0, 64<<10)
	// Same path a block takes, landing after its piece was hashed.
	bad := []byte("tampered")
	if err := s.run.write(0, 100, len(bad), func() error { return s.writer.WriteAt(0, 100, bad) }); err != nil {
		t.Fatal(err)
	}
	f.deliver(t, s, f.all()[1:]...)
	got := s.run.finish(func(int) []string { return s.run.algos }, func(i int) string { return filepath.Join(f.dir, f.m.Files[i].Path) })
	if _, ok := got[0]; ok {
		t.Fatal("running result used after a write into the hashed range")
	}
	err := s.applyDestDigests(f.sources)
	if err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("full read must find the change: %v", err)
	}
}

// Bytes that change on disk between the piece's verify and the hasher's
// re-read fail the re-read check and invalidate the file.
func TestRunningHash_ChangedBeforeReReadInvalidates(t *testing.T) {
	smallRunningHash(t)
	f := newRHFixture(t, 64<<10, 512<<10)
	s := f.open(t)
	f.deliver(t, s, 1, 2) // verified, but the prefix waits for piece 0
	path := filepath.Join(f.dir, f.m.Files[0].Path)
	fh, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fh.WriteAt([]byte("bitrot"), 64<<10+10)
	_ = fh.Close()
	f.deliver(t, s, f.all()[3:]...)
	f.deliver(t, s, 0)
	got := s.run.finish(func(int) []string { return s.run.algos }, func(i int) string { return path })
	if _, ok := got[0]; ok {
		t.Fatal("running result used although piece 1 changed before its re-read")
	}
	if err := s.applyDestDigests(f.sources); err == nil {
		t.Fatal("full read must report the mismatch")
	}
}

// The source sent fewer algorithms than the manifest announced: no running
// result (its algorithm set differs); the full read is used.
func TestRunningHash_AlgorithmMismatchFallsBack(t *testing.T) {
	smallRunningHash(t)
	f := newRHFixture(t, 64<<10, 256<<10)
	for k, d := range f.sources {
		delete(d.Algos, hash.AlgoSHA3_256)
		f.sources[k] = d
	}
	s := f.open(t)
	f.deliver(t, s, f.all()...)
	if err := s.applyDestDigests(f.sources); err != nil {
		t.Fatal(err)
	}
	if d := f.m.Files[0].DestDigest; d == nil || d.Running || len(d.Algos) != 1 {
		t.Fatalf("dest digest %+v", d)
	}
}

// Off unless the manifest announces digests; small files are left to the
// final read.
func TestRunningHash_OnlyWhenUseful(t *testing.T) {
	f := newRHFixture(t, 64<<10, 256<<10)
	f.m.DigestAlgos = nil
	if rh := newRunningHash(&v2Session{}, f.m, nil); rh != nil {
		t.Fatal("running hash without digests")
	}
	f.m.DigestAlgos = []string{hash.AlgoSHA256}
	if rh := newRunningHash(&v2Session{}, f.m, nil); rh != nil { // 256 KiB < 16 MiB minimum
		rh.close()
		t.Fatal("running hash for a small file")
	}
}

func waitHashed(t *testing.T, s *v2Session, fileIndex int, n int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		s.run.mu.Lock()
		h := s.run.files[fileIndex].hashed
		s.run.mu.Unlock()
		if h >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("hasher reached %d of %d bytes", h, n)
		}
		time.Sleep(time.Millisecond)
	}
}
