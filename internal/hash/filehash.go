package hash

import (
	"fmt"
	"hash"
	"io"
	"os"
	"strings"
	"time"

	"crypto/sha256"

	"golang.org/x/crypto/sha3"
)

const (
	AlgoSHA256   = "sha256"
	AlgoSHA3_256 = "sha3-256"
)

// FileDigest is a whole-file hash set with timing for forensic logs.
type FileDigest struct {
	Path        string            `json:"path,omitempty"`
	Bytes       int64             `json:"bytes"`
	StartedUTC  string            `json:"started_utc,omitempty"`
	FinishedUTC string            `json:"finished_utc,omitempty"`
	Algos       map[string]string `json:"algos"`
	// DestOnly means the sender skipped a source re-hash on resume; the
	// receiver should hash dest when the transfer completes and not compare.
	DestOnly bool `json:"dest_only,omitempty"`
}

// FileHasher computes the selected whole-file digests in one pass.
type FileHasher struct {
	algos  []string
	hashes []hash.Hash
	w      io.Writer
	bytes  int64
	start  time.Time
}

// ParseAlgos parses a comma-separated digest list. Empty is allowed (no hashing).
func ParseAlgos(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		a := strings.ToLower(strings.TrimSpace(part))
		if a == "" {
			continue
		}
		switch a {
		case AlgoSHA256, AlgoSHA3_256:
		default:
			return nil, fmt.Errorf("unknown digest %q (valid: %s, %s)", a, AlgoSHA256, AlgoSHA3_256)
		}
		if seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out, nil
}

// NewFileHasher returns a hasher for the given algorithms.
func NewFileHasher(algos []string) (*FileHasher, error) {
	if len(algos) == 0 {
		return nil, fmt.Errorf("no digest algorithms")
	}
	h := &FileHasher{start: time.Now().UTC()}
	var ws []io.Writer
	for _, a := range algos {
		var hh hash.Hash
		switch a {
		case AlgoSHA256:
			hh = sha256.New()
		case AlgoSHA3_256:
			hh = sha3.New256()
		default:
			return nil, fmt.Errorf("unknown digest %q", a)
		}
		h.algos = append(h.algos, a)
		h.hashes = append(h.hashes, hh)
		ws = append(ws, hh)
	}
	h.w = io.MultiWriter(ws...)
	return h, nil
}

func (h *FileHasher) Write(p []byte) (int, error) {
	n, err := h.w.Write(p)
	h.bytes += int64(n)
	return n, err
}

// Finish returns the digest set. Hasher must not be used after Finish.
func (h *FileHasher) Finish() FileDigest {
	d := FileDigest{
		Bytes:       h.bytes,
		StartedUTC:  h.start.UTC().Format(time.RFC3339),
		FinishedUTC: time.Now().UTC().Format(time.RFC3339),
		Algos:       make(map[string]string, len(h.algos)),
	}
	for i, a := range h.algos {
		d.Algos[a] = fmt.Sprintf("%x", h.hashes[i].Sum(nil))
	}
	return d
}

// ProgressFunc reports whole-file hash progress.
type ProgressFunc func(done, total int64)

// HashFile hashes an on-disk file with the selected algorithms.
func HashFile(path string, algos []string) (FileDigest, error) {
	return HashFileProgress(path, algos, nil)
}

// HashFileProgress is HashFile with optional progress callbacks.
func HashFileProgress(path string, algos []string, onProgress ProgressFunc) (FileDigest, error) {
	h, err := NewFileHasher(algos)
	if err != nil {
		return FileDigest{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return FileDigest{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return FileDigest{}, err
	}
	total := st.Size()
	w := io.Writer(h)
	if onProgress != nil {
		w = &progressWriter{w: h, total: total, report: onProgress}
		onProgress(0, total)
	}
	if _, err := io.Copy(w, f); err != nil {
		return FileDigest{}, err
	}
	if onProgress != nil {
		onProgress(total, total)
	}
	d := h.Finish()
	d.Path = path
	return d, nil
}

type progressWriter struct {
	w      io.Writer
	n      int64
	total  int64
	last   time.Time
	report ProgressFunc
}

func (p *progressWriter) Write(b []byte) (int, error) {
	n, err := p.w.Write(b)
	p.n += int64(n)
	now := time.Now()
	if p.last.IsZero() || now.Sub(p.last) >= 200*time.Millisecond || p.n == p.total {
		p.report(p.n, p.total)
		p.last = now
	}
	return n, err
}

// Compare reports whether dest matches source for every algorithm present on source.
// Empty or nil source algorithms fail closed (L-10).
func Compare(source, dest FileDigest) error {
	if len(source.Algos) == 0 {
		return fmt.Errorf("digest: no algorithms")
	}
	if dest.Algos == nil {
		return fmt.Errorf("digest: destination has no hashes")
	}
	if source.Bytes != 0 && dest.Bytes != 0 && source.Bytes != dest.Bytes {
		return fmt.Errorf("digest: size mismatch source=%d dest=%d", source.Bytes, dest.Bytes)
	}
	for algo, want := range source.Algos {
		got, ok := dest.Algos[algo]
		if !ok {
			return fmt.Errorf("digest: destination missing %s", algo)
		}
		if got != want {
			return fmt.Errorf("digest mismatch %s: source=%s dest=%s", algo, want, got)
		}
	}
	return nil
}

// FormatLine is a single forensic log line for a file digest.
func FormatLine(role string, d FileDigest) string {
	path := d.Path
	if path == "" {
		path = "."
	}
	var parts []string
	for _, a := range []string{AlgoSHA256, AlgoSHA3_256} {
		if v, ok := d.Algos[a]; ok {
			parts = append(parts, a+"="+v)
		}
	}
	for a, v := range d.Algos {
		if a != AlgoSHA256 && a != AlgoSHA3_256 {
			parts = append(parts, a+"="+v)
		}
	}
	return fmt.Sprintf("Digest %s file=%s bytes=%d %s started=%s finished=%s",
		role, path, d.Bytes, strings.Join(parts, " "), d.StartedUTC, d.FinishedUTC)
}
