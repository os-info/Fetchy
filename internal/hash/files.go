package hash

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"
)

// FileJob is one file for HashFiles.
type FileJob struct {
	Path  string
	Algos []string
}

// FilesHooks are optional HashFiles callbacks. HashFiles never runs two of
// them at the same time, so they may print or touch shared state freely.
type FilesHooks struct {
	// OnStart is called when job i starts hashing.
	OnStart func(i int)
	// OnProgress reports bytes hashed so far over all jobs. Like
	// HashFileContext it starts at (0, total), is throttled, and ends with
	// (total, total) on success; total is the sum of the sizes at start.
	OnProgress ProgressFunc
}

// JobError is the error of one HashFiles job.
type JobError struct {
	Index int
	Err   error
}

func (e *JobError) Error() string { return fmt.Sprintf("file %d: %v", e.Index, e.Err) }
func (e *JobError) Unwrap() error { return e.Err }

// Limits for hashing several files at once.
var (
	// maxParallelFiles bounds the files hashed at the same time.
	maxParallelFiles = 4
	// bigFileSize: files this large are hashed one at a time (in parallel
	// with small files only). A single big file already keeps the disk
	// busy; several big sequential streams at once make spinning disks
	// seek.
	bigFileSize int64 = 64 << 20
)

// HashFiles hashes every job and returns the digests in job order. A single
// job is exactly HashFileContext. With several, up to maxParallelFiles are
// hashed at once (at most one of them bigFileSize or larger), which hides
// per-file latency when there are many small files. Each file is still
// hashed in one sequential pass, so the digests are the same as hashing the
// files one after the other.
//
// On failure it stops the other jobs and returns a *JobError for the first
// failed job in job order, or ctx.Err() if ctx was cancelled.
func HashFiles(ctx context.Context, jobs []FileJob, hooks FilesHooks) ([]FileDigest, error) {
	out := make([]FileDigest, len(jobs))
	if len(jobs) == 0 {
		return out, nil
	}
	if len(jobs) == 1 {
		return hashSingle(ctx, jobs[0], hooks, out)
	}
	workers := max(1, min(maxParallelFiles, runtime.GOMAXPROCS(0), len(jobs)))

	sizes := make([]int64, len(jobs))
	var total int64
	for i, j := range jobs {
		if st, err := os.Stat(j.Path); err == nil {
			sizes[i] = st.Size()
			total += sizes[i]
		}
	}

	var cbMu sync.Mutex // serializes hooks and guards done/last
	var done int64
	var last time.Time
	report := func(n int64) {
		if hooks.OnProgress == nil {
			return
		}
		cbMu.Lock()
		defer cbMu.Unlock()
		done += n
		now := time.Now()
		if last.IsZero() || now.Sub(last) >= progressEvery {
			hooks.OnProgress(done, total)
			last = now
		}
	}
	if hooks.OnProgress != nil {
		hooks.OnProgress(0, total)
	}

	ictx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make([]error, len(jobs))
	next := make(chan int)
	var bigMu sync.Mutex
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				if ictx.Err() != nil {
					errs[i] = ictx.Err()
					continue
				}
				big := sizes[i] >= bigFileSize
				if big {
					bigMu.Lock()
				}
				if hooks.OnStart != nil {
					cbMu.Lock()
					hooks.OnStart(i)
					cbMu.Unlock()
				}
				d, err := hashOne(ictx, jobs[i], report)
				if big {
					bigMu.Unlock()
				}
				out[i], errs[i] = d, err
				if err != nil {
					cancel()
				}
			}
		}()
	}
	for i := range jobs {
		next <- i
	}
	close(next)
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Jobs stopped by our own cancel report context.Canceled; the cause is
	// the first real failure, in job order.
	for i, err := range errs {
		if err != nil && !errors.Is(err, context.Canceled) {
			return nil, &JobError{Index: i, Err: err}
		}
	}
	if hooks.OnProgress != nil {
		hooks.OnProgress(total, total)
	}
	return out, nil
}

func hashSingle(ctx context.Context, j FileJob, hooks FilesHooks, out []FileDigest) ([]FileDigest, error) {
	if hooks.OnStart != nil {
		hooks.OnStart(0)
	}
	d, err := HashFileContext(ctx, j.Path, j.Algos, hooks.OnProgress)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &JobError{Index: 0, Err: err}
	}
	out[0] = d
	return out, nil
}

// hashOne opens and hashes one job, reporting raw byte counts to onHashed.
func hashOne(ctx context.Context, j FileJob, onHashed func(int64)) (FileDigest, error) {
	f, err := os.Open(j.Path)
	if err != nil {
		return FileDigest{}, err
	}
	defer func() { _ = f.Close() }()
	return hashOpen(ctx, f, j.Path, j.Algos, onHashed)
}

// hashOpen hashes the open file f from its current offset to EOF.
func hashOpen(ctx context.Context, f *os.File, path string, algos []string, onHashed func(int64)) (FileDigest, error) {
	h, err := NewFileHasher(algos)
	if err != nil {
		return FileDigest{}, err
	}
	AdviseSequential(f)
	if err := h.hashFrom(ctx, f, onHashed); err != nil {
		return FileDigest{}, err
	}
	d := h.Finish()
	d.Path = path
	return d, nil
}
