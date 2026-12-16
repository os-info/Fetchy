package sender

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/state"
)

type countFile struct {
	*os.File
	n int64
}

func (c *countFile) Read(p []byte) (int, error) {
	n, err := c.File.Read(p)
	c.n += int64(n)
	return n, err
}

func twoPieceManifest() *manifest.Manifest {
	return &manifest.Manifest{
		PieceSize:   4,
		BlockSize:   4,
		TotalPieces: 2,
		TotalSize:   8,
		Files:       []manifest.FileMeta{{Path: "f", Size: 8, PieceCount: 2}},
	}
}

func TestPrefixHaveBytes_StopsAtFirstGap(t *testing.T) {
	m := &manifest.Manifest{
		PieceSize:   4,
		TotalPieces: 4,
		TotalSize:   16,
		Files:       []manifest.FileMeta{{Path: "f", Size: 16, PieceCount: 4}},
	}
	bf := state.NewBitfield(4)
	bf.Set(0)
	bf.Set(1)
	bf.Set(3)
	x := &v2xfer{m: m, sched: NewScheduler(bf, 4, 4<<20)}
	if got := x.prefixHaveBytes(0); got != 8 {
		t.Fatalf("prefixHaveBytes=%d, want 8 (stop at piece 2)", got)
	}
}

func TestPrefixHaveBytes_ZeroWhenEmpty(t *testing.T) {
	m := twoPieceManifest()
	x := &v2xfer{m: m, sched: NewScheduler(state.NewBitfield(2), 2, 4<<20)}
	if got := x.prefixHaveBytes(0); got != 0 {
		t.Fatalf("empty prefix=%d", got)
	}
}

func TestResumeScan_DoesNotMoveSent(t *testing.T) {
	x := &v2xfer{
		s: &Sender{config: Config{
			OnWaitTick: func(string) {},
			OnStatus:   func(string) {},
		}},
		m: twoPieceManifest(),
	}
	x.sent.Store(8)
	scan := x.newResumeScan(8)
	if scan == nil {
		t.Fatal("expected scanner")
	}
	scan.minTick = 0
	scan.note(4)
	scan.finish()
	if got := x.sent.Load(); got != 8 {
		t.Fatalf("sent=%d after scan, want 8 (must not count as transferred)", got)
	}
}

func TestResumeScan_TickThenDone(t *testing.T) {
	var ticks, done []string
	x := &v2xfer{
		s: &Sender{config: Config{
			OnWaitTick: func(msg string) { ticks = append(ticks, msg) },
			OnStatus:   func(msg string) { done = append(done, msg) },
		}},
		m: twoPieceManifest(),
	}
	scan := x.newResumeScan(8)
	scan.minTick = 0
	scan.note(4)
	scan.finish()
	if len(ticks) == 0 {
		t.Fatal("expected in-place scan tick")
	}
	if !strings.Contains(ticks[0], "Resume scan:") {
		t.Fatalf("tick %q", ticks[0])
	}
	if len(done) != 1 {
		t.Fatalf("done=%d, want 1", len(done))
	}
	if !strings.Contains(done[0], "Resume scan done") {
		t.Fatalf("done %q", done[0])
	}
}

func TestStreamReader_AllHaveEmitsScanDone(t *testing.T) {
	var ticks, done []string
	m := twoPieceManifest()
	bf := state.NewBitfield(2)
	bf.Set(0)
	bf.Set(1)
	x := &v2xfer{
		s: &Sender{config: Config{
			OnWaitTick: func(msg string) { ticks = append(ticks, msg) },
			OnStatus:   func(msg string) { done = append(done, msg) },
		}},
		m:        m,
		sched:    NewScheduler(bf, 2, 4<<20),
		pieces:   make(map[uint32]*pieceSend),
		scanTick: time.Nanosecond,
	}
	x.seedProgress()
	sent0 := x.sent.Load()
	if sent0 != 8 {
		t.Fatalf("seed sent=%d", sent0)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := x.streamReader(ctx, bytes.NewReader(bytes.Repeat([]byte("x"), 8)), 8, 4, 4, 0, "f"); err != nil {
		t.Fatal(err)
	}
	if x.sent.Load() != sent0 {
		t.Fatalf("sent moved during have-prefix scan: %d -> %d", sent0, x.sent.Load())
	}
	if len(done) == 0 {
		t.Fatalf("no scan-done status; ticks=%v", ticks)
	}
	if !strings.Contains(done[len(done)-1], "Resume scan done") {
		t.Fatalf("done %q", done[len(done)-1])
	}
}

// Resume with --digest and no saved source hash state (state lost, or the
// transfer began on an older version): the have-prefix is read once, hashed
// and not sent, so the digest is a real source digest. Saved state removes
// even that read (TestStreamReader_SavedStateSkipsPrefixRead).
func TestStreamReader_SeekSkipsHavePrefixWithDigest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	payload := []byte("abcdefgh")
	if err := os.WriteFile(path, payload, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cf := &countFile{File: f}

	m := twoPieceManifest()
	bf := state.NewBitfield(2)
	bf.Set(0)
	bf.Set(1)
	var sourceDigests int
	x := &v2xfer{
		s: &Sender{config: Config{
			DigestAlgos: []string{hash.AlgoSHA256},
			StateDir:    t.TempDir(),
			OnWaitTick:  func(string) {},
			OnDigest:    func(hash.FileDigest) { sourceDigests++ },
		}},
		m:      m,
		sched:  NewScheduler(bf, 2, 4<<20),
		pieces: make(map[uint32]*pieceSend),
	}
	x.seedProgress()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := x.streamReader(ctx, cf, 8, 4, 4, 0, "f"); err != nil {
		t.Fatal(err)
	}
	if cf.n != 8 {
		t.Fatalf("no saved state: want the prefix read once (8 bytes), read %d", cf.n)
	}
	if len(x.digests) != 1 || x.digests[0].DestOnly {
		t.Fatalf("want a source digest, got %+v", x.digests)
	}
	if sourceDigests != 1 {
		t.Fatalf("source digests reported: %d", sourceDigests)
	}
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func TestStreamReader_NonSeekableWithDigestReadsPrefix(t *testing.T) {
	payload := []byte("abcdefgh")
	cr := &countReader{r: bytes.NewReader(payload)}
	m := twoPieceManifest()
	bf := state.NewBitfield(2)
	bf.Set(0)
	bf.Set(1)
	x := &v2xfer{
		s: &Sender{config: Config{
			DigestAlgos: []string{hash.AlgoSHA256},
			OnStatus:    func(string) {},
			OnWaitTick:  func(string) {},
		}},
		m:      m,
		sched:  NewScheduler(bf, 2, 4<<20),
		pieces: make(map[uint32]*pieceSend),
	}
	x.seedProgress()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := x.streamReader(ctx, cr, 8, 4, 4, 0, "f"); err != nil {
		t.Fatal(err)
	}
	if cr.n != 8 {
		t.Fatalf("non-seekable --digest must re-read prefix, read %d", cr.n)
	}
	if len(x.digests) != 1 || x.digests[0].DestOnly {
		t.Fatalf("want source digest, got %+v", x.digests)
	}
}

func TestStreamReader_NoHaveNoScan(t *testing.T) {
	var ticks, done []string
	m := twoPieceManifest()
	x := &v2xfer{
		s: &Sender{config: Config{
			OnWaitTick:    func(msg string) { ticks = append(ticks, msg) },
			OnStatus:      func(msg string) { done = append(done, msg) },
			PieceDeadline: time.Millisecond,
		}},
		m:      m,
		sched:  NewScheduler(state.NewBitfield(2), 2, 4<<20),
		pieces: make(map[uint32]*pieceSend),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_ = x.streamReader(ctx, bytes.NewReader(bytes.Repeat([]byte("x"), 8)), 8, 4, 4, 0, "f")
	for _, s := range append(ticks, done...) {
		if strings.Contains(s, "Resume scan") {
			t.Fatalf("fresh send must not scan: %q", s)
		}
	}
}

// A prefix skipped in no time reports no rate and no ETA, not a huge figure,
// and the percentage stays a plain number.
func TestResumeScan_TickHasNoAbsurdRate(t *testing.T) {
	var ticks []string
	x := &v2xfer{
		s: &Sender{config: Config{
			OnWaitTick: func(msg string) { ticks = append(ticks, msg) },
		}},
		m: twoPieceManifest(),
	}
	scan := x.newResumeScan(8 << 30)
	scan.minTick = 0
	scan.note(8 << 30)
	if len(ticks) != 1 {
		t.Fatalf("ticks %q", ticks)
	}
	for _, bad := range []string{"MISSING", "NOVERB", "EXTRA", "0000"} {
		if strings.Contains(ticks[0], bad) {
			t.Fatalf("tick %q contains %q", ticks[0], bad)
		}
	}
	if !strings.Contains(ticks[0], "(100.0%)") || !strings.Contains(ticks[0], "0.0 MB/s") || !strings.Contains(ticks[0], "ETA unknown") {
		t.Fatalf("tick %q", ticks[0])
	}
}
