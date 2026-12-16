package hash

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// legacyHashFile is the pre-pipeline HashFileProgress body: one goroutine,
// io.Copy with its 32 KiB buffer, algorithms one after the other through
// io.MultiWriter. The new path must give byte-identical digests.
func legacyHashFile(path string, algos []string) (FileDigest, error) {
	h, err := NewFileHasher(algos)
	if err != nil {
		return FileDigest{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return FileDigest{}, err
	}
	defer func() { _ = f.Close() }()
	if _, err := io.Copy(h, f); err != nil {
		return FileDigest{}, err
	}
	d := h.Finish()
	d.Path = path
	return d, nil
}

var algoCombos = [][]string{
	{AlgoSHA256},
	{AlgoSHA3_256},
	{AlgoSHA256, AlgoSHA3_256},
	{AlgoSHA3_256, AlgoSHA256},
}

var pipeSizes = []int{
	0, 1, 31, 32<<10 - 1, 32 << 10, 32<<10 + 1,
	pipeBufSize - 1, pipeBufSize, pipeBufSize + 1,
	pipeBufs * pipeBufSize, pipeBufs*pipeBufSize + 7,
	7*pipeBufSize + 13, // more buffers than the rotation holds
}

func writeRandom(t testing.TB, dir string, name string, n int, seed int64) string {
	t.Helper()
	data := make([]byte, n)
	rand.New(rand.NewSource(seed)).Read(data)
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func sameDigest(t *testing.T, label string, want, got FileDigest) {
	t.Helper()
	if got.Bytes != want.Bytes {
		t.Fatalf("%s: bytes %d, want %d", label, got.Bytes, want.Bytes)
	}
	if len(got.Algos) != len(want.Algos) {
		t.Fatalf("%s: algos %v, want %v", label, got.Algos, want.Algos)
	}
	for a, v := range want.Algos {
		if got.Algos[a] != v {
			t.Fatalf("%s: %s=%s, want %s", label, a, got.Algos[a], v)
		}
	}
}

func TestHashFileContext_MatchesLegacy(t *testing.T) {
	dir := t.TempDir()
	for i, n := range pipeSizes {
		p := writeRandom(t, dir, fmt.Sprintf("f%d", i), n, int64(n))
		for _, algos := range algoCombos {
			label := fmt.Sprintf("size=%d algos=%v", n, algos)
			want, err := legacyHashFile(p, algos)
			if err != nil {
				t.Fatal(err)
			}
			got, err := HashFileContext(context.Background(), p, algos, nil)
			if err != nil {
				t.Fatalf("%s: %v", label, err)
			}
			sameDigest(t, label, want, got)
			if got.Path != p {
				t.Fatalf("%s: path %q", label, got.Path)
			}
		}
	}
}

func TestHashFileProgress_TotalsAndOrder(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []int{0, 5, 3*pipeBufSize + 11} {
		p := writeRandom(t, dir, fmt.Sprintf("p%d", n), n, 7)
		var calls [][2]int64
		_, err := HashFileProgress(p, []string{AlgoSHA256, AlgoSHA3_256}, func(done, total int64) {
			calls = append(calls, [2]int64{done, total})
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(calls) < 2 || calls[0] != [2]int64{0, int64(n)} || calls[len(calls)-1] != [2]int64{int64(n), int64(n)} {
			t.Fatalf("size %d: calls %v", n, calls)
		}
		for i := 1; i < len(calls); i++ {
			if calls[i][0] < calls[i-1][0] || calls[i][0] > int64(n) || calls[i][1] != int64(n) {
				t.Fatalf("size %d: progress not monotonic or over total: %v", n, calls)
			}
		}
	}
}

func TestHashFileContext_Errors(t *testing.T) {
	dir := t.TempDir()
	if _, err := HashFileContext(context.Background(), filepath.Join(dir, "missing"), []string{AlgoSHA256}, nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	p := writeRandom(t, dir, "x", 100, 1)
	if _, err := HashFileContext(context.Background(), p, []string{"md5"}, nil); err == nil {
		t.Fatal("unknown algorithm accepted")
	}
	if _, err := HashFileContext(context.Background(), p, nil, nil); err == nil {
		t.Fatal("no algorithm accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := HashFileContext(ctx, p, []string{AlgoSHA256}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
}

// cancelReader cancels after a number of reads.
type cancelReader struct {
	r      io.Reader
	after  int
	cancel func()
}

func (c *cancelReader) Read(p []byte) (int, error) {
	if c.after--; c.after == 0 {
		c.cancel()
	}
	return c.r.Read(p)
}

type failReader struct {
	r    io.Reader
	left int
}

var errDisk = errors.New("disk on fire")

func (f *failReader) Read(p []byte) (int, error) {
	if f.left <= 0 {
		return 0, errDisk
	}
	if len(p) > f.left {
		p = p[:f.left]
	}
	n, err := f.r.Read(p)
	f.left -= n
	return n, err
}

func TestPipeHash_CancelMidStream(t *testing.T) {
	data := bytes.Repeat([]byte{1}, 10*pipeBufSize)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h, _ := NewFileHasher([]string{AlgoSHA256, AlgoSHA3_256})
	err := h.hashFrom(ctx, &cancelReader{r: bytes.NewReader(data), after: 3, cancel: cancel}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	if h.Bytes() >= int64(len(data)) {
		t.Fatalf("hashed everything despite cancel: %d", h.Bytes())
	}
}

func TestPipeHash_ReadError(t *testing.T) {
	data := bytes.Repeat([]byte{2}, 5*pipeBufSize)
	h, _ := NewFileHasher([]string{AlgoSHA256})
	var reported int64
	err := h.hashFrom(context.Background(), &failReader{r: bytes.NewReader(data), left: 2*pipeBufSize + 5}, func(n int64) { reported += n })
	if !errors.Is(err, errDisk) {
		t.Fatalf("err %v", err)
	}
	if reported > 2*pipeBufSize+5 {
		t.Fatalf("reported %d bytes past the error", reported)
	}
}

func TestPipeHash_NoGoroutineLeak(t *testing.T) {
	before := numGoroutines()
	for i := 0; i < 20; i++ {
		h, _ := NewFileHasher([]string{AlgoSHA256, AlgoSHA3_256})
		_ = h.hashFrom(context.Background(), &failReader{r: bytes.NewReader(make([]byte, 3*pipeBufSize)), left: pipeBufSize + 1}, nil)
	}
	deadline := time.Now().Add(2 * time.Second)
	for numGoroutines() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := numGoroutines(); after > before {
		t.Fatalf("goroutines %d -> %d", before, after)
	}
}

// numGoroutines counts goroutines running pipeHash workers.
func numGoroutines() int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return strings.Count(string(buf[:n]), "hash.pipeHash.func")
}

func TestHashFiles_MatchesLegacyInOrder(t *testing.T) {
	defer setBigFileSize(3 * pipeBufSize)()
	dir := t.TempDir()
	var jobs []FileJob
	var want []FileDigest
	sizes := []int{0, 1, pipeBufSize + 3, 4*pipeBufSize + 1, 17, 0, 5*pipeBufSize - 9, 32 << 10, 3, pipeBufSize}
	for i, n := range sizes {
		p := writeRandom(t, dir, fmt.Sprintf("m%02d", i), n, int64(100+i))
		algos := algoCombos[i%len(algoCombos)]
		jobs = append(jobs, FileJob{Path: p, Algos: algos})
		d, err := legacyHashFile(p, algos)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, d)
	}
	var total int64
	for _, n := range sizes {
		total += int64(n)
	}
	var inHook atomic.Int32
	enter := func() {
		if inHook.Add(1) != 1 {
			t.Error("hooks called concurrently")
		}
	}
	started := make(map[int]int)
	var calls [][2]int64
	got, err := HashFiles(context.Background(), jobs, FilesHooks{
		OnStart: func(i int) {
			enter()
			defer inHook.Add(-1)
			started[i]++
		},
		OnProgress: func(done, tot int64) {
			enter()
			defer inHook.Add(-1)
			calls = append(calls, [2]int64{done, tot})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(jobs) {
		t.Fatalf("got %d digests", len(got))
	}
	for i := range jobs {
		sameDigest(t, jobs[i].Path, want[i], got[i])
		if got[i].Path != jobs[i].Path {
			t.Fatalf("result %d is for %s", i, got[i].Path)
		}
		if started[i] != 1 {
			t.Fatalf("job %d started %d times", i, started[i])
		}
	}
	if calls[0] != [2]int64{0, total} || calls[len(calls)-1] != [2]int64{total, total} {
		t.Fatalf("progress ends %v .. %v, total %d", calls[0], calls[len(calls)-1], total)
	}
	for i := 1; i < len(calls); i++ {
		if calls[i][0] < calls[i-1][0] || calls[i][0] > total {
			t.Fatalf("progress not monotonic: %v", calls)
		}
	}
}

func TestHashFiles_SingleJobIsHashFileContext(t *testing.T) {
	dir := t.TempDir()
	p := writeRandom(t, dir, "one", 2*pipeBufSize+1, 9)
	want, _ := legacyHashFile(p, []string{AlgoSHA256})
	var last [2]int64
	got, err := HashFiles(context.Background(), []FileJob{{Path: p, Algos: []string{AlgoSHA256}}}, FilesHooks{
		OnProgress: func(d, tot int64) { last = [2]int64{d, tot} },
	})
	if err != nil {
		t.Fatal(err)
	}
	sameDigest(t, "single", want, got[0])
	if last != [2]int64{2*pipeBufSize + 1, 2*pipeBufSize + 1} {
		t.Fatalf("last progress %v", last)
	}
	if out, err := HashFiles(context.Background(), nil, FilesHooks{}); err != nil || len(out) != 0 {
		t.Fatalf("empty: %v %v", out, err)
	}
}

func TestHashFiles_FirstErrorInJobOrder(t *testing.T) {
	dir := t.TempDir()
	var jobs []FileJob
	for i := 0; i < 12; i++ {
		p := writeRandom(t, dir, fmt.Sprintf("e%02d", i), 1000+i, int64(i))
		jobs = append(jobs, FileJob{Path: p, Algos: []string{AlgoSHA256}})
	}
	jobs[9].Path = filepath.Join(dir, "gone9")
	jobs[4].Path = filepath.Join(dir, "gone4")
	_, err := HashFiles(context.Background(), jobs, FilesHooks{})
	var je *JobError
	if !errors.As(err, &je) || je.Index != 4 || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err %v", err)
	}
	// One job: same error type.
	_, err = HashFiles(context.Background(), jobs[4:5], FilesHooks{})
	if !errors.As(err, &je) || je.Index != 0 {
		t.Fatalf("single err %v", err)
	}
}

func TestHashFiles_Cancelled(t *testing.T) {
	dir := t.TempDir()
	var jobs []FileJob
	for i := 0; i < 8; i++ {
		jobs = append(jobs, FileJob{Path: writeRandom(t, dir, fmt.Sprintf("c%d", i), 3*pipeBufSize, int64(i)), Algos: []string{AlgoSHA3_256}})
	}
	ctx, cancel := context.WithCancel(context.Background())
	starts := 0
	_, err := HashFiles(ctx, jobs, FilesHooks{OnStart: func(int) {
		if starts++; starts == 2 {
			cancel()
		}
	}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	if _, err := HashFiles(ctx2, jobs[:1], FilesHooks{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("single cancelled: %v", err)
	}
}

func setBigFileSize(n int64) func() {
	old := bigFileSize
	bigFileSize = n
	return func() { bigFileSize = old }
}
