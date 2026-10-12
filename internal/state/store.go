package state

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/os-info/Fetchy/internal/manifest"
)

// Sidecar is the JSON metadata next to an on-disk bitfield cache.
type Sidecar struct {
	ManifestID      string `json:"manifest_id"`
	PieceSize       int64  `json:"piece_size"`
	PieceCount      int    `json:"piece_count"`
	FsyncGeneration uint64 `json:"fsync_generation"`
	DirtyFromPiece  uint32 `json:"dirty_from_piece"`
}

// Store persists a bitfield cache and sidecar under <output>/.fetchy-state/.
type Store struct {
	bitfieldPath string
	sidecarPath  string
	manifestID   string
	pieceCount   int
	pieceSize    int64
}

// ResumeKey is a stable id for dest resume state. It depends on case, piece
// size, and each file's path+size — not the per-send transfer UUID — so a
// new send after Ctrl-C, idle timeout, or a dropped path loads the same
// bitfield.
func ResumeKey(m *manifest.Manifest) string {
	if m == nil {
		return ""
	}
	h := sha256.New()
	fmt.Fprintf(h, "fetchy-resume-v1\ncase=%s\npiece=%d\n", m.Case, m.PieceSize)
	for _, f := range m.Files {
		if f.IsDir {
			continue
		}
		fmt.Fprintf(h, "%s\t%d\n", filepath.ToSlash(f.Path), f.Size)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ID is the store filename stem (resume key or transfer UUID).
func (s *Store) ID() string {
	if s == nil {
		return ""
	}
	return s.manifestID
}

// NewStore creates a store for <output>/.fetchy-state/<id>.bitfield and
// <id>.sidecar.json. Rejects unsafe manifest IDs the same way NewStateFile does.
func NewStore(outputDir, manifestID string, pieceCount int, pieceSize int64) (*Store, error) {
	if !validManifestID.MatchString(manifestID) {
		return nil, fmt.Errorf("invalid manifest ID: %q (must be alphanumeric/dash/underscore, 1-255 chars)", manifestID)
	}
	dir := filepath.Join(outputDir, stateDir)
	return &Store{
		bitfieldPath: filepath.Join(dir, manifestID+".bitfield"),
		sidecarPath:  filepath.Join(dir, manifestID+".sidecar.json"),
		manifestID:   manifestID,
		pieceCount:   pieceCount,
		pieceSize:    pieceSize,
	}, nil
}

// Save writes the bitfield and sidecar atomically (temp + rename).
// Files are 0600; the state directory is 0700.
func (s *Store) Save(b *Bitfield, sc Sidecar) error {
	dir := filepath.Dir(s.bitfieldPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := writeAtomic(dir, s.bitfieldPath, b.Bytes()); err != nil {
		return err
	}
	data, err := json.MarshalIndent(sc, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(dir, s.sidecarPath, data)
}

// Load reads the cached bitfield and sidecar.
// Returns ErrStateNotFound if either file is missing.
func (s *Store) Load() (*Bitfield, Sidecar, error) {
	raw, err := os.ReadFile(s.bitfieldPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, Sidecar{}, ErrStateNotFound
		}
		return nil, Sidecar{}, err
	}
	scData, err := os.ReadFile(s.sidecarPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, Sidecar{}, ErrStateNotFound
		}
		return nil, Sidecar{}, err
	}
	var sc Sidecar
	if err := json.Unmarshal(scData, &sc); err != nil {
		return nil, Sidecar{}, fmt.Errorf("%w: sidecar json: %v", ErrInvalidState, err)
	}
	if sc.ManifestID != s.manifestID || sc.PieceCount != s.pieceCount || sc.PieceSize != s.pieceSize {
		return nil, Sidecar{}, fmt.Errorf("%w: sidecar identity mismatch", ErrInvalidState)
	}
	n := s.pieceCount
	if n == 0 {
		n = sc.PieceCount
	}
	bf, err := ParseBitfield(n, raw)
	if err != nil {
		return nil, Sidecar{}, fmt.Errorf("%w: %v", ErrInvalidState, err)
	}
	return bf, sc, nil
}

// Delete removes the bitfield and sidecar. Missing files are not an error.
func (s *Store) Delete() error {
	if err := removeIfPresent(s.bitfieldPath); err != nil {
		return err
	}
	return removeIfPresent(s.sidecarPath)
}

// Reconstruct hashes on-disk piece bytes in [dirtyFrom, TotalPieces) and
// sets a have-bit only when SHA-256 matches hashes[i]. Pieces < dirtyFrom
// stay clear; OverlayCache copies the cache prefix afterward.
// Missing or short files leave the bit clear.
//
// An all-zero hashes[i] is "unknown" (the in-memory table starts that way
// on every reconnect). Those pieces are not read — comparing dest to a
// zero digest can never match, and scanning a multi-TB unread tail blocked
// the bitfield for tens of minutes.
func Reconstruct(outputDir string, m *manifest.Manifest, hashes [][32]byte, dirtyFrom uint32) (*Bitfield, error) {
	return ReconstructProgress(outputDir, m, hashes, dirtyFrom, nil)
}

// ReconstructProgress is Reconstruct with a per-piece progress callback
// (pieces done, pieces total, pieces matched, bytes read so far), so a
// multi-TiB resume verify is observable. Files are kept open across
// consecutive pieces instead of reopened per piece.
func ReconstructProgress(outputDir string, m *manifest.Manifest, hashes [][32]byte, dirtyFrom uint32, progress func(done, total, matched int, bytes int64)) (*Bitfield, error) {
	if len(hashes) != m.TotalPieces {
		return nil, fmt.Errorf("state: hash count %d != total pieces %d", len(hashes), m.TotalPieces)
	}
	bf := NewBitfield(m.TotalPieces)
	total := m.TotalPieces - int(dirtyFrom)
	if total < 0 {
		total = 0
	}
	var f *os.File
	openIndex := -1
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	var buf []byte
	var zero [32]byte
	done, matched := 0, 0
	var bytes int64
	report := func() {
		if progress != nil {
			progress(done, total, matched, bytes)
		}
	}
	for i := int(dirtyFrom); i < m.TotalPieces; i++ {
		// An unknown (all-zero) expected hash can never match and its
		// bit would be cleared by the caller anyway: skip the disk read.
		if hashes[i] == zero {
			done++
			report()
			continue
		}
		fileIndex, offset, length, ok := m.PieceSpan(uint32(i))
		if !ok || length <= 0 {
			done++
			report()
			continue
		}
		if fileIndex != openIndex {
			if f != nil {
				f.Close()
			}
			openIndex = fileIndex
			f, _ = os.Open(filepath.Join(outputDir, m.Files[fileIndex].Path))
		}
		if f == nil {
			done++
			report()
			continue
		}
		if int64(cap(buf)) < length {
			buf = make([]byte, length)
		}
		b := buf[:length]
		n, err := f.ReadAt(b, offset)
		done++
		if err != nil || int64(n) != length {
			report()
			continue
		}
		bytes += length
		if sha256.Sum256(b) == hashes[i] {
			bf.Set(uint32(i))
			matched++
		}
		report()
	}
	return bf, nil
}

// OverlayCache copies cache bits in [0, dirtyFrom) into dst.
func OverlayCache(dst *Bitfield, cache *Bitfield, dirtyFrom uint32) {
	if dst == nil || cache == nil {
		return
	}
	limit := int(dirtyFrom)
	if limit > dst.n {
		limit = dst.n
	}
	if limit > cache.n {
		limit = cache.n
	}
	for i := 0; i < limit; i++ {
		if cache.Has(uint32(i)) {
			dst.Set(uint32(i))
		} else {
			dst.Clear(uint32(i))
		}
	}
}

func writeAtomic(dir, dest string, data []byte) error {
	tmpFile, err := os.CreateTemp(dir, ".fetchy-state-*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	if err := tmpFile.Chmod(0600); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("failed to set state file permissions: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, dest)
}

func removeIfPresent(path string) error {
	err := os.Remove(path)
	if err != nil && os.IsNotExist(err) {
		return nil
	}
	return err
}
