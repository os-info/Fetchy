// Package manifest provides types and functions for describing file transfers.
package manifest

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/os-info/Fetchy/internal/hash"
)

// v2 piece / block size bounds (power-of-two).
const (
	MinPieceSize = 256 << 10 // 256 KiB
	MaxPieceSize = 16 << 20  // 16 MiB
	MinBlockSize = 16 << 10  // 16 KiB
	MaxBlockSize = 1 << 20   // 1 MiB
	PieceHashLen = 64        // hex-encoded SHA-256
)

// ChunkMeta describes a single chunk of a file.
type ChunkMeta struct {
	Index  int    `json:"index"`
	Offset int64  `json:"offset"`
	Size   int64  `json:"size"`
	Hash   string `json:"hash"` // hex-encoded SHA256
}

// FileMeta describes a single file in a transfer.
type FileMeta struct {
	Path         string           `json:"path"` // relative path
	Size         int64            `json:"size"`
	Mode         uint32           `json:"mode"` // file permissions
	ModTime      time.Time        `json:"mod_time"`
	IsDir        bool             `json:"is_dir"`
	Chunks       []ChunkMeta      `json:"chunks,omitempty"`
	PieceCount   int              `json:"piece_count"`
	Pieces       []string         `json:"pieces,omitempty"` // hex SHA-256; local final only
	SourceDigest *hash.FileDigest `json:"source_digest,omitempty"`
	DestDigest   *hash.FileDigest `json:"dest_digest,omitempty"`
}

// Manifest describes an entire transfer including all files and their chunks.
type Manifest struct {
	ID          string    `json:"id"` // unique transfer ID (UUID)
	Created     time.Time `json:"created"`
	Case        string    `json:"case,omitempty"` // optional operator tag (single path component)
	TotalSize   int64     `json:"total_size"`
	TotalChunks int       `json:"total_chunks"`
	ChunkSize   int64     `json:"chunk_size"` // default chunk size used (v1)
	PieceSize   int64     `json:"piece_size"` // v2 piece size
	BlockSize   int64     `json:"block_size"` // v2 block size within a piece
	TotalPieces int       `json:"total_pieces"`
	// DigestAlgos are the whole-file digests the sender will send before
	// complete (sender --digest). A receiver that sees it refuses to finalize
	// a transfer whose source digests did not all arrive. Empty: the sender
	// sends none (and an older sender never says).
	DigestAlgos []string   `json:"digest_algos,omitempty"`
	Files       []FileMeta `json:"files"`
}

// MaxCaseLen is the maximum length of a case tag used as a directory name.
const MaxCaseLen = 128

// SafeRelName sanitizes a case/tag for use as a single directory name.
// Empty input stays empty (no subdirectory). Anything that would be ".",
// "..", or empty after cleaning becomes "unknown".
func SafeRelName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	safe := filepath.Base(filepath.Clean(b.String()))
	if safe == "" || safe == "." || safe == ".." {
		return "unknown"
	}
	if len(safe) > MaxCaseLen {
		safe = safe[:MaxCaseLen]
	}
	return safe
}

// ParseCase validates a user-supplied case tag. Empty is allowed (no tag).
// Rejects values that would change under SafeRelName so senders see the
// error instead of a silently rewritten directory name.
func ParseCase(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if len(s) > MaxCaseLen {
		return "", fmt.Errorf("case tag too long (%d > %d)", len(s), MaxCaseLen)
	}
	safe := SafeRelName(s)
	if safe != s {
		return "", fmt.Errorf("invalid case tag %q: use letters, digits, hyphen, and underscore only", s)
	}
	return safe, nil
}

// NewManifest creates a new manifest with a generated UUID and current timestamp.
func NewManifest() *Manifest {
	return &Manifest{
		ID:      uuid.New().String(),
		Created: time.Now().UTC(),
		Files:   make([]FileMeta, 0),
	}
}

// PieceCountFor returns the number of pieces for a file of the given size.
// Empty files have zero pieces; otherwise ceil(fileSize/pieceSize).
func PieceCountFor(fileSize, pieceSize int64) int {
	if fileSize == 0 || pieceSize <= 0 {
		return 0
	}
	n := fileSize / pieceSize
	if fileSize%pieceSize != 0 {
		n++
	}
	return int(n)
}

// AddFile adds a file to the manifest and updates the totals.
func (m *Manifest) AddFile(meta FileMeta) {
	if m.PieceSize > 0 {
		if meta.IsDir {
			meta.PieceCount = 0
		} else if meta.PieceCount == 0 {
			meta.PieceCount = PieceCountFor(meta.Size, m.PieceSize)
		}
		m.TotalPieces += meta.PieceCount
	}
	m.Files = append(m.Files, meta)
	m.TotalSize += meta.Size
	m.TotalChunks += len(meta.Chunks)
}

// GlobalPiece maps a (file index, piece-in-file) pair to a global piece index.
func (m *Manifest) GlobalPiece(fileIndex, pieceInFile int) (uint32, bool) {
	if m.PieceSize <= 0 || fileIndex < 0 || fileIndex >= len(m.Files) || pieceInFile < 0 {
		return 0, false
	}
	pc := m.filePieceCount(fileIndex)
	if pieceInFile >= pc {
		return 0, false
	}
	var global uint32
	for i := 0; i < fileIndex; i++ {
		global += uint32(m.filePieceCount(i))
	}
	return global + uint32(pieceInFile), true
}

// PieceSpan maps a global piece index to its owning file, byte offset, and length.
func (m *Manifest) PieceSpan(global uint32) (fileIndex int, offset, length int64, ok bool) {
	if m.PieceSize <= 0 {
		return 0, 0, 0, false
	}
	remaining := int(global)
	for i := range m.Files {
		pc := m.filePieceCount(i)
		if remaining < pc {
			offset = int64(remaining) * m.PieceSize
			length = m.PieceSize
			size := m.Files[i].Size
			// SECURITY: Saturating fit — offset+length must not wrap int64 (L-1).
			if offset > size || length > size-offset {
				length = size - offset
			}
			if length < 0 {
				length = 0
			}
			return i, offset, length, true
		}
		remaining -= pc
	}
	return 0, 0, 0, false
}

// WireCopy returns a deep copy of the manifest with every file's Pieces cleared
// so the JSON control message stays small (metadata-only on the wire).
func (m *Manifest) WireCopy() *Manifest {
	if m == nil {
		return nil
	}
	cp := *m
	if m.Files != nil {
		cp.Files = make([]FileMeta, len(m.Files))
		for i, f := range m.Files {
			cp.Files[i] = f
			cp.Files[i].Pieces = nil
			cp.Files[i].SourceDigest = nil
			cp.Files[i].DestDigest = nil
			if f.Chunks != nil {
				cp.Files[i].Chunks = make([]ChunkMeta, len(f.Chunks))
				copy(cp.Files[i].Chunks, f.Chunks)
			}
		}
	}
	return &cp
}

func (m *Manifest) filePieceCount(i int) int {
	if m.Files[i].IsDir {
		return 0
	}
	if m.Files[i].PieceCount != 0 {
		return m.Files[i].PieceCount
	}
	return PieceCountFor(m.Files[i].Size, m.PieceSize)
}

func isPowerOfTwo(n int64) bool {
	return n > 0 && n&(n-1) == 0
}

// ToJSON serializes the manifest to JSON.
func (m *Manifest) ToJSON() ([]byte, error) {
	return json.MarshalIndent(m, "", "  ")
}

// FromJSON deserializes a manifest from JSON.
func FromJSON(data []byte) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// SECURITY: Upper bounds for manifest validation (L6 — LOW, H-2).
const (
	MaxFiles     = 1_000_000
	MaxTotalSize = 100 * 1024 * 1024 * 1024 * 1024 // 100 TB
	MaxPieces    = 1 << 22                         // 4.2M ⇒ ≤128 MiB of [32]byte hashes
)

var validManifestID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_\-]{0,254}$`)

// Validation errors
var (
	ErrEmptyID       = errors.New("manifest: empty ID")
	ErrZeroCreated   = errors.New("manifest: zero created time")
	ErrNoFiles       = errors.New("manifest: no files")
	ErrTooManyFiles  = errors.New("manifest: too many files")
	ErrTotalTooLarge = errors.New("manifest: total size exceeds maximum")
	ErrNegativeSize  = errors.New("manifest: negative size")
	ErrEmptyFilePath = errors.New("manifest: empty file path")
	ErrInvalidChunk  = errors.New("manifest: invalid chunk")
	ErrPathTraversal = errors.New("manifest: path traversal detected")
	ErrWindowsPath   = errors.New("manifest: Windows absolute or UNC path detected")
	ErrInvalidPiece  = errors.New("manifest: invalid piece size")
	ErrInvalidBlock  = errors.New("manifest: invalid block size")
	ErrInvalidPieces = errors.New("manifest: invalid pieces")
	ErrTooManyPieces = errors.New("manifest: too many pieces")
)

// Validate performs basic validation on the manifest.
func (m *Manifest) Validate() error {
	if m.ID == "" {
		return ErrEmptyID
	}
	// SECURITY: Validate manifest ID format to prevent path traversal in state files (M9 — MEDIUM).
	if !validManifestID.MatchString(m.ID) {
		return fmt.Errorf("manifest: invalid ID format: %q", m.ID)
	}
	if m.Created.IsZero() {
		return ErrZeroCreated
	}
	if len(m.Files) == 0 {
		return ErrNoFiles
	}
	// SECURITY: Upper bound on file count to prevent resource exhaustion (L6 — LOW).
	if len(m.Files) > MaxFiles {
		return ErrTooManyFiles
	}
	if m.TotalSize < 0 {
		return ErrNegativeSize
	}
	if m.ChunkSize < 0 {
		return ErrNegativeSize
	}
	if m.Case != "" {
		safe, err := ParseCase(m.Case)
		if err != nil || safe != m.Case {
			return fmt.Errorf("manifest: invalid case %q", m.Case)
		}
	}

	// v2 piece map: Chunks may be empty when PieceSize is set.
	if m.PieceSize > 0 {
		if !isPowerOfTwo(m.PieceSize) || m.PieceSize < MinPieceSize || m.PieceSize > MaxPieceSize {
			return ErrInvalidPiece
		}
		if !isPowerOfTwo(m.BlockSize) || m.BlockSize < MinBlockSize || m.BlockSize > MaxBlockSize || m.BlockSize > m.PieceSize {
			return ErrInvalidBlock
		}
	} else if m.TotalPieces > 0 || anyFileHasPieceCount(m) {
		return fmt.Errorf("%w: piece_size required", ErrInvalidPiece)
	}

	var totalSize int64
	for i := range m.Files {
		f := &m.Files[i]
		if f.Path == "" {
			return ErrEmptyFilePath
		}
		// SECURITY: Reject Windows absolute paths and UNC paths (I3 — INFO),
		// on the raw wire string so every receiver OS refuses them the same way.
		if windowsRooted(f.Path) {
			return ErrWindowsPath
		}
		// Wire paths use '/'. Windows senders before the separator fix sent
		// '\'; treat it as a separator so sub\note.txt lands as sub/note.txt
		// on Linux and macOS too (a literal '\' cannot appear in a Windows name).
		f.Path = strings.ReplaceAll(f.Path, `\`, "/")
		// Check for path traversal attempts
		if strings.Contains(f.Path, "..") || filepath.IsAbs(f.Path) || strings.HasPrefix(f.Path, "/") {
			return ErrPathTraversal
		}
		if strings.ContainsAny(f.Path, "\x00\n\r\t") {
			return ErrPathTraversal
		}
		// Clean and verify the path doesn't escape
		cleaned := path.Clean(f.Path)
		if strings.HasPrefix(cleaned, "..") {
			return ErrPathTraversal
		}
		// SECURITY: Store the cleaned path back to prevent later use of unclean paths (M20).
		// path.Clean, not filepath.Clean: the stored form stays '/' on every
		// OS (filepath.Clean turns '/' into '\' on Windows, and a Windows
		// sender then put '\' on the wire again).
		f.Path = cleaned
		if err := validWindowsPath(f.Path); err != nil {
			return err
		}
		if f.Size < 0 {
			return ErrNegativeSize
		}
		// SECURITY: Check for integer overflow before adding (M7 — MEDIUM).
		if totalSize > 0 && f.Size > MaxTotalSize-totalSize {
			return ErrTotalTooLarge
		}
		totalSize += f.Size

		if m.PieceSize > 0 {
			want := 0
			if !f.IsDir {
				want = PieceCountFor(f.Size, m.PieceSize)
			}
			if f.PieceCount != want {
				return fmt.Errorf("manifest: file %q piece_count %d != %d", f.Path, f.PieceCount, want)
			}
			if len(f.Pieces) > 0 {
				if len(f.Pieces) != f.PieceCount {
					return fmt.Errorf("%w: file %q len(pieces)=%d piece_count=%d",
						ErrInvalidPieces, f.Path, len(f.Pieces), f.PieceCount)
				}
				for j, h := range f.Pieces {
					if len(h) != PieceHashLen {
						return fmt.Errorf("%w: file %q piece %d hash length %d",
							ErrInvalidPieces, f.Path, j, len(h))
					}
					if _, err := hex.DecodeString(h); err != nil {
						return fmt.Errorf("%w: file %q piece %d not hex: %v",
							ErrInvalidPieces, f.Path, j, err)
					}
				}
			}
		}

		// SECURITY: Detect duplicate chunk indices (M10 — MEDIUM).
		seenChunks := make(map[int]bool, len(f.Chunks))
		for _, c := range f.Chunks {
			if seenChunks[c.Index] {
				return fmt.Errorf("manifest: duplicate chunk index %d in file %q", c.Index, f.Path)
			}
			seenChunks[c.Index] = true
			if c.Index < 0 || c.Offset < 0 || c.Size <= 0 {
				return ErrInvalidChunk
			}
			// SECURITY: Saturating fit — Offset+Size must not wrap int64 (L-1 / M8).
			if c.Offset > f.Size || c.Size > f.Size-c.Offset {
				return ErrInvalidChunk
			}
		}
	}

	// SECURITY: Upper bound on total size to prevent resource exhaustion (L6 — LOW).
	if totalSize > MaxTotalSize {
		return ErrTotalTooLarge
	}

	// Never trust wire total_pieces: a negative value panics make(), and a
	// huge value allocates before any piece data arrives.
	if m.PieceSize > 0 {
		var wantPieces int
		for i := range m.Files {
			pc := m.Files[i].PieceCount
			if pc < 0 || pc > MaxPieces || wantPieces > MaxPieces-pc {
				return ErrTooManyPieces
			}
			wantPieces += pc
		}
		if wantPieces > MaxPieces || m.TotalPieces > MaxPieces {
			return ErrTooManyPieces
		}
		if m.TotalPieces != wantPieces {
			return fmt.Errorf("%w: total_pieces %d != %d", ErrInvalidPieces, m.TotalPieces, wantPieces)
		}
	} else if m.TotalPieces < 0 || m.TotalChunks < 0 {
		return ErrNegativeSize
	}

	return nil
}

// NormalizeWirePath is the form Validate stores for a wire path: '\' read as
// a separator, then cleaned, '/'-separated on every OS. It does no safety
// checks; use it only to match a wire path against a validated manifest.
func NormalizeWirePath(p string) string {
	return path.Clean(strings.ReplaceAll(p, `\`, "/"))
}

// windowsRooted reports a raw wire path that Windows would resolve outside
// the destination: UNC or device (\\host, //host, \\?\), root-relative (\x),
// or a drive-letter prefix (C:\x, C:/x, C:x). Only a leading single ASCII
// letter followed by ':' counts as a drive.
func windowsRooted(p string) bool {
	if p != "" && p[0] == '\\' {
		return true // root-relative, and UNC/device (\\, \/)
	}
	if len(p) >= 2 && p[0] == '/' && (p[1] == '/' || p[1] == '\\') {
		return true // UNC with forward slashes
	}
	if len(p) >= 2 && p[1] == ':' && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) {
		return true
	}
	return false
}

func anyFileHasPieceCount(m *Manifest) bool {
	for i := range m.Files {
		if m.Files[i].PieceCount > 0 {
			return true
		}
	}
	return false
}

// validWindowsPath rejects reserved device names, ADS (':' in a component),
// and a case-insensitive .fetchy-state first component.
func validWindowsPath(rel string) error {
	slash := filepath.ToSlash(rel)
	first := true
	for len(slash) > 0 {
		var comp string
		if i := strings.IndexByte(slash, '/'); i >= 0 {
			comp, slash = slash[:i], slash[i+1:]
		} else {
			comp, slash = slash, ""
		}
		if comp == "" || comp == "." {
			continue
		}
		if first && strings.EqualFold(comp, ".fetchy-state") {
			return ErrPathTraversal
		}
		first = false
		if strings.Contains(comp, ":") {
			return ErrWindowsPath
		}
		if isWindowsReservedName(comp) {
			return ErrWindowsPath
		}
	}
	return nil
}

func isWindowsReservedName(comp string) bool {
	name := comp
	if i := strings.LastIndex(comp, "."); i >= 0 {
		name = comp[:i]
	}
	switch strings.ToUpper(name) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	}
	return false
}
