package manifest

import (
	"errors"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewManifest(t *testing.T) {
	m := NewManifest()

	if m.ID == "" {
		t.Error("expected non-empty ID")
	}
	if m.Created.IsZero() {
		t.Error("expected non-zero created time")
	}
	if m.Files == nil {
		t.Error("expected initialized files slice")
	}
}

func TestAddFile(t *testing.T) {
	m := NewManifest()
	m.ChunkSize = 1024

	file1 := FileMeta{
		Path:    "test/file1.txt",
		Size:    2048,
		Mode:    0644,
		ModTime: time.Now(),
		IsDir:   false,
		Chunks: []ChunkMeta{
			{Index: 0, Offset: 0, Size: 1024, Hash: "abc123"},
			{Index: 1, Offset: 1024, Size: 1024, Hash: "def456"},
		},
	}

	file2 := FileMeta{
		Path:    "test/file2.txt",
		Size:    512,
		Mode:    0644,
		ModTime: time.Now(),
		IsDir:   false,
		Chunks: []ChunkMeta{
			{Index: 0, Offset: 0, Size: 512, Hash: "ghi789"},
		},
	}

	m.AddFile(file1)
	m.AddFile(file2)

	if len(m.Files) != 2 {
		t.Errorf("expected 2 files, got %d", len(m.Files))
	}
	if m.TotalSize != 2560 {
		t.Errorf("expected total size 2560, got %d", m.TotalSize)
	}
	if m.TotalChunks != 3 {
		t.Errorf("expected total chunks 3, got %d", m.TotalChunks)
	}
}

func TestSerializationRoundtrip(t *testing.T) {
	original := NewManifest()
	original.Case = "2026-001"
	original.ChunkSize = 4096
	original.AddFile(FileMeta{
		Path:    "data/document.pdf",
		Size:    8192,
		Mode:    0644,
		ModTime: time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC),
		IsDir:   false,
		Chunks: []ChunkMeta{
			{Index: 0, Offset: 0, Size: 4096, Hash: "a1b2c3d4e5f6"},
			{Index: 1, Offset: 4096, Size: 4096, Hash: "f6e5d4c3b2a1"},
		},
	})
	original.AddFile(FileMeta{
		Path:    "data/images",
		Size:    0,
		Mode:    0755,
		ModTime: time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC),
		IsDir:   true,
		Chunks:  nil,
	})

	// Serialize
	jsonData, err := original.ToJSON()
	if err != nil {
		t.Fatalf("ToJSON failed: %v", err)
	}

	// Deserialize
	restored, err := FromJSON(jsonData)
	if err != nil {
		t.Fatalf("FromJSON failed: %v", err)
	}

	// Verify fields match
	if restored.ID != original.ID {
		t.Errorf("ID mismatch: got %q, want %q", restored.ID, original.ID)
	}
	if !restored.Created.Equal(original.Created) {
		t.Errorf("Created mismatch: got %v, want %v", restored.Created, original.Created)
	}
	if restored.TotalSize != original.TotalSize {
		t.Errorf("TotalSize mismatch: got %d, want %d", restored.TotalSize, original.TotalSize)
	}
	if restored.TotalChunks != original.TotalChunks {
		t.Errorf("TotalChunks mismatch: got %d, want %d", restored.TotalChunks, original.TotalChunks)
	}
	if restored.ChunkSize != original.ChunkSize {
		t.Errorf("ChunkSize mismatch: got %d, want %d", restored.ChunkSize, original.ChunkSize)
	}
	if restored.Case != original.Case {
		t.Errorf("Case mismatch: got %q, want %q", restored.Case, original.Case)
	}
	if len(restored.Files) != len(original.Files) {
		t.Fatalf("Files length mismatch: got %d, want %d", len(restored.Files), len(original.Files))
	}

	// Verify first file
	if restored.Files[0].Path != original.Files[0].Path {
		t.Errorf("File path mismatch: got %q, want %q", restored.Files[0].Path, original.Files[0].Path)
	}
	if len(restored.Files[0].Chunks) != len(original.Files[0].Chunks) {
		t.Errorf("Chunks length mismatch: got %d, want %d", len(restored.Files[0].Chunks), len(original.Files[0].Chunks))
	}
	if restored.Files[0].Chunks[0].Hash != original.Files[0].Chunks[0].Hash {
		t.Errorf("Chunk hash mismatch: got %q, want %q", restored.Files[0].Chunks[0].Hash, original.Files[0].Chunks[0].Hash)
	}

	// Verify second file (directory)
	if !restored.Files[1].IsDir {
		t.Error("expected IsDir to be true for second file")
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		setup   func() *Manifest
		wantErr error
	}{
		{
			name: "valid manifest",
			setup: func() *Manifest {
				m := NewManifest()
				m.ChunkSize = 1024
				m.AddFile(FileMeta{
					Path:    "test.txt",
					Size:    100,
					Mode:    0644,
					ModTime: time.Now(),
					Chunks: []ChunkMeta{
						{Index: 0, Offset: 0, Size: 100, Hash: "abc"},
					},
				})
				return m
			},
			wantErr: nil,
		},
		{
			name: "empty ID",
			setup: func() *Manifest {
				m := NewManifest()
				m.ID = ""
				m.AddFile(FileMeta{Path: "test.txt", Size: 100})
				return m
			},
			wantErr: ErrEmptyID,
		},
		{
			name: "zero created time",
			setup: func() *Manifest {
				m := NewManifest()
				m.Created = time.Time{}
				m.AddFile(FileMeta{Path: "test.txt", Size: 100})
				return m
			},
			wantErr: ErrZeroCreated,
		},
		{
			name: "no files",
			setup: func() *Manifest {
				return NewManifest()
			},
			wantErr: ErrNoFiles,
		},
		{
			name: "negative total size",
			setup: func() *Manifest {
				m := NewManifest()
				m.TotalSize = -1
				m.Files = []FileMeta{{Path: "test.txt", Size: 100}}
				return m
			},
			wantErr: ErrNegativeSize,
		},
		{
			name: "empty file path",
			setup: func() *Manifest {
				m := NewManifest()
				m.Files = []FileMeta{{Path: "", Size: 100}}
				return m
			},
			wantErr: ErrEmptyFilePath,
		},
		{
			name: "negative file size",
			setup: func() *Manifest {
				m := NewManifest()
				m.Files = []FileMeta{{Path: "test.txt", Size: -100}}
				return m
			},
			wantErr: ErrNegativeSize,
		},
		{
			name: "invalid chunk - negative index",
			setup: func() *Manifest {
				m := NewManifest()
				m.Files = []FileMeta{{
					Path: "test.txt",
					Size: 100,
					Chunks: []ChunkMeta{
						{Index: -1, Offset: 0, Size: 100, Hash: "abc"},
					},
				}}
				return m
			},
			wantErr: ErrInvalidChunk,
		},
		{
			name: "invalid chunk - zero size",
			setup: func() *Manifest {
				m := NewManifest()
				m.Files = []FileMeta{{
					Path: "test.txt",
					Size: 100,
					Chunks: []ChunkMeta{
						{Index: 0, Offset: 0, Size: 0, Hash: "abc"},
					},
				}}
				return m
			},
			wantErr: ErrInvalidChunk,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := tt.setup()
			err := m.Validate()
			if err != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestFromJSONInvalid(t *testing.T) {
	_, err := FromJSON([]byte("invalid json"))
	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestValidatePathTraversal(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr error
	}{
		{
			name:    "path with parent directory reference",
			path:    "../etc/passwd",
			wantErr: ErrPathTraversal,
		},
		{
			name:    "path with embedded parent reference",
			path:    "foo/../../../etc/passwd",
			wantErr: ErrPathTraversal,
		},
		{
			name:    "absolute path unix",
			path:    "/etc/passwd",
			wantErr: ErrPathTraversal,
		},
		{
			name:    "path starting with backslash",
			path:    "\\Windows\\System32",
			wantErr: ErrPathTraversal,
		},
		{
			name:    "valid relative path",
			path:    "subdir/file.txt",
			wantErr: nil,
		},
		{
			name:    "valid simple path",
			path:    "file.txt",
			wantErr: nil,
		},
		{
			name:    "windows drive letter",
			path:    "C:Windows/System32",
			wantErr: ErrWindowsPath,
		},
		{
			name:    "windows unc",
			path:    `\\server\share\file`,
			wantErr: ErrPathTraversal,
		},
		{
			name:    "dot-dot as filename component after clean",
			path:    "foo/bar/../../outside",
			wantErr: ErrPathTraversal,
		},
		{
			name:    "reserved state directory",
			path:    ".fetchy-state/poison.bitfield",
			wantErr: ErrPathTraversal,
		},
		{
			name:    "reserved state directory case-insensitive",
			path:    ".FETCHY-STATE/poison.bitfield",
			wantErr: ErrPathTraversal,
		},
		{
			name:    "windows reserved NUL",
			path:    "NUL",
			wantErr: ErrWindowsPath,
		},
		{
			name:    "windows reserved CON.txt",
			path:    "CON.txt",
			wantErr: ErrWindowsPath,
		},
		{
			name:    "windows reserved COM1",
			path:    "dir/COM1",
			wantErr: ErrWindowsPath,
		},
		{
			name:    "windows ADS colon",
			path:    "report:hidden",
			wantErr: ErrWindowsPath,
		},
		{
			name:    "tab in path",
			path:    "x\t0\ny",
			wantErr: ErrPathTraversal,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := NewManifest()
			m.Files = []FileMeta{{Path: tt.path, Size: 100}}
			err := m.Validate()
			if err != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestPieceCountFor(t *testing.T) {
	if n := PieceCountFor(0, 4<<20); n != 0 {
		t.Fatalf("empty file: %d", n)
	}
	if n := PieceCountFor(4<<20, 4<<20); n != 1 {
		t.Fatalf("exact: %d", n)
	}
	if n := PieceCountFor((4<<20)+1, 4<<20); n != 2 {
		t.Fatalf("short last: %d", n)
	}
}

func TestPieceSpan_TwoFiles(t *testing.T) {
	m := NewManifest()
	m.PieceSize = 4 << 20
	m.BlockSize = 256 << 10
	m.AddFile(FileMeta{Path: "a.bin", Size: 4 << 20, Mode: 0644, ModTime: time.Now()})
	m.AddFile(FileMeta{Path: "b.bin", Size: (4 << 20) + 100, Mode: 0644, ModTime: time.Now()})
	if m.TotalPieces != 3 {
		t.Fatalf("TotalPieces=%d", m.TotalPieces)
	}
	fi, off, length, ok := m.PieceSpan(2)
	if !ok || fi != 1 || off != 4<<20 || length != 100 {
		t.Fatalf("span(2)=%d %d %d ok=%v", fi, off, length, ok)
	}
	g, ok := m.GlobalPiece(1, 0)
	if !ok || g != 1 {
		t.Fatalf("global=%d", g)
	}
}

func TestWireCopy_StripsPieces(t *testing.T) {
	m := NewManifest()
	m.PieceSize = 4 << 20
	m.BlockSize = 256 << 10
	m.AddFile(FileMeta{Path: "a.bin", Size: 4 << 20, Mode: 0644, ModTime: time.Now(),
		Pieces: []string{strings.Repeat("ab", 32)}})
	w := m.WireCopy()
	if len(w.Files[0].Pieces) != 0 {
		t.Fatal("wire copy must strip pieces")
	}
	if len(m.Files[0].Pieces) != 1 {
		t.Fatal("original must keep pieces")
	}
}

func TestValidate_V2EmptyPiecesOK(t *testing.T) {
	m := NewManifest()
	m.PieceSize = 4 << 20
	m.BlockSize = 256 << 10
	m.AddFile(FileMeta{Path: "a.bin", Size: 100, Mode: 0644, ModTime: time.Now()})
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSafeRelName(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"", ""},
		{"  ", ""},
		{"2026-001", "2026-001"},
		{"CASE_42", "CASE_42"},
		{"../etc", "___etc"},
		{"a/b", "a_b"},
		{"..", "__"},
		{".", "_"},
		{"foo bar", "foo_bar"},
	}
	for _, tt := range tests {
		if got := SafeRelName(tt.in); got != tt.want {
			t.Errorf("SafeRelName(%q)=%q, want %q", tt.in, got, tt.want)
		}
	}
	long := strings.Repeat("a", MaxCaseLen+10)
	if got := SafeRelName(long); len(got) != MaxCaseLen {
		t.Errorf("SafeRelName long len=%d, want %d", len(got), MaxCaseLen)
	}
}

func TestParseCase(t *testing.T) {
	got, err := ParseCase("2026-001")
	if err != nil || got != "2026-001" {
		t.Fatalf("ParseCase valid: %q %v", got, err)
	}
	if _, err := ParseCase("a/b"); err == nil {
		t.Fatal("ParseCase path separator: want error")
	}
	if _, err := ParseCase(strings.Repeat("a", MaxCaseLen+1)); err == nil {
		t.Fatal("ParseCase too long: want error")
	}
	got, err = ParseCase("  ")
	if err != nil || got != "" {
		t.Fatalf("ParseCase empty: %q %v", got, err)
	}
}

func TestValidate_RejectsBadTotalPieces(t *testing.T) {
	ok := NewManifest()
	ok.PieceSize = 4 << 20
	ok.BlockSize = 256 << 10
	ok.AddFile(FileMeta{Path: "a.bin", Size: 100, Mode: 0644, ModTime: time.Now()})
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}

	neg := *ok
	neg.Files = append([]FileMeta(nil), ok.Files...)
	neg.TotalPieces = -1
	if err := neg.Validate(); err == nil {
		t.Fatal("negative total_pieces must fail Validate")
	}

	huge := *ok
	huge.Files = append([]FileMeta(nil), ok.Files...)
	huge.TotalPieces = 100_000_000
	if err := huge.Validate(); err == nil {
		t.Fatal("mismatched huge total_pieces must fail Validate")
	}
}

func TestValidate_RejectsMaxPieces(t *testing.T) {
	m := NewManifest()
	m.PieceSize = MinPieceSize
	m.BlockSize = MinBlockSize
	n := MaxPieces + 1
	m.AddFile(FileMeta{Path: "x", Size: int64(n) * MinPieceSize, Mode: 0644, ModTime: time.Now()})
	if m.TotalPieces != n {
		t.Fatalf("TotalPieces=%d, want %d", m.TotalPieces, n)
	}
	if err := m.Validate(); err != ErrTooManyPieces {
		t.Fatalf("Validate() error = %v, want ErrTooManyPieces", err)
	}
}

func TestValidate_RejectsPieceSizeZeroWithPieces(t *testing.T) {
	m := NewManifest()
	m.PieceSize = 0
	m.TotalPieces = 1
	m.Files = []FileMeta{{Path: "x", Size: 0}}
	err := m.Validate()
	if err == nil {
		t.Fatal("PieceSize=0 with TotalPieces=1 must fail Validate")
	}
	if !errors.Is(err, ErrInvalidPiece) {
		t.Fatalf("Validate() error = %v, want ErrInvalidPiece", err)
	}
}

func TestValidate_ChunkOffsetOverflow(t *testing.T) {
	m := NewManifest()
	m.Files = []FileMeta{{
		Path: "x", Size: 100,
		Chunks: []ChunkMeta{{Index: 0, Offset: math.MaxInt64 - 5, Size: 10, Hash: "aa"}},
	}}
	if err := m.Validate(); err != ErrInvalidChunk {
		t.Fatalf("Validate() error = %v, want ErrInvalidChunk", err)
	}
}

func TestValidate_RejectsUnsafeCase(t *testing.T) {
	m := NewManifest()
	m.Files = []FileMeta{{Path: "file.txt", Size: 1}}
	m.Case = "../etc"
	if err := m.Validate(); err == nil {
		t.Fatal("case traversal must fail Validate")
	}
	m.Case = " foo"
	if err := m.Validate(); err == nil {
		t.Fatal("case with surrounding space must fail Validate")
	}
	m.Case = "CASE_42"
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestAddFile_DirHasZeroPieces(t *testing.T) {
	m := NewManifest()
	m.PieceSize = 4 << 20
	m.BlockSize = 256 << 10
	m.AddFile(FileMeta{Path: "sub", Size: 4096, Mode: 0755, IsDir: true, ModTime: time.Now()})
	m.AddFile(FileMeta{Path: "sub/a.bin", Size: 100, Mode: 0644, ModTime: time.Now()})
	if m.Files[0].PieceCount != 0 {
		t.Fatalf("dir PieceCount=%d, want 0", m.Files[0].PieceCount)
	}
	if m.TotalPieces != 1 {
		t.Fatalf("TotalPieces=%d, want 1 (file only)", m.TotalPieces)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := m.PieceSpan(0); !ok {
		t.Fatal("piece 0 should belong to the file")
	}
}

// Windows senders before 1.4.6 put '\' on the wire. The receiver must store
// sub\note.txt as sub/note.txt, and the traversal checks still apply.
func TestValidate_BackslashSeparatorsNormalized(t *testing.T) {
	ok := NewManifest()
	ok.AddFile(FileMeta{Path: `sub\deeper\note.txt`, Size: 3})
	if err := ok.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if got := filepath.ToSlash(ok.Files[0].Path); got != "sub/deeper/note.txt" {
		t.Fatalf("path = %q, want sub/deeper/note.txt", got)
	}
	for _, bad := range []string{`..\evil.txt`, `sub\..\..\evil.txt`, `\\host\share\x`, `\rooted.txt`, `C:\Windows\x`} {
		m := NewManifest()
		m.AddFile(FileMeta{Path: bad, Size: 1})
		if err := m.Validate(); err == nil {
			t.Errorf("Validate(%q) = nil, want error", bad)
		}
	}
}
