package state

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/manifest"
)

func TestBitfield_SetClearEncode(t *testing.T) {
	b := NewBitfield(10)
	b.Set(0)
	b.Set(9)
	if !b.Has(0) || !b.Has(9) || b.Has(1) || b.Count() != 2 {
		t.Fatalf("bits: count=%d", b.Count())
	}
	raw := b.Bytes()
	if len(raw) != 2 {
		t.Fatalf("len=%d", len(raw))
	}
	got, err := ParseBitfield(10, raw)
	if err != nil || !got.Has(9) {
		t.Fatal(err)
	}
	if _, err := ParseBitfield(10, []byte{1}); err == nil {
		t.Fatal("bad length must fail")
	}
}

func TestReconstruct_ZerosVsHashedZeroVsMissing(t *testing.T) {
	dir := t.TempDir()
	// 8-byte file, piece size 8 → one piece
	data := make([]byte, 8) // zeros
	zeroHash := sha256.Sum256(data)
	nonzero := bytesRepeat(8, 0xff)
	nonzeroHash := sha256.Sum256(nonzero)

	path := filepath.Join(dir, "img.bin")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	m := v2man("img.bin", 8, 8)

	bf, err := Reconstruct(dir, m, [][32]byte{zeroHash}, 0)
	if err != nil || !bf.Has(0) {
		t.Fatalf("zero piece should match: has=%v err=%v", bf != nil && bf.Has(0), err)
	}
	bf, err = Reconstruct(dir, m, [][32]byte{nonzeroHash}, 0)
	if err != nil || bf.Has(0) {
		t.Fatal("preallocated zeros must not match a nonzero hash")
	}
	os.Remove(path)
	bf, err = Reconstruct(dir, m, [][32]byte{zeroHash}, 0)
	if err != nil || bf.Has(0) {
		t.Fatal("missing file must be clear")
	}
}

func TestReconstruct_SkipsUnknownZeroDigest(t *testing.T) {
	dir := t.TempDir()
	data := bytesRepeat(8, 0xaa)
	if err := os.WriteFile(filepath.Join(dir, "img.bin"), data, 0600); err != nil {
		t.Fatal(err)
	}
	m := v2man("img.bin", 8, 8)
	var unknown [32]byte
	bf, err := Reconstruct(dir, m, [][32]byte{unknown}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if bf.Has(0) {
		t.Fatal("unknown (all-zero) hash must not be treated as a dest digest")
	}
}

func TestReconstruct_ShortFileAndDirtyRegion(t *testing.T) {
	dir := t.TempDir()
	// two 4-byte pieces, file only 4 bytes
	p0 := []byte{1, 2, 3, 4}
	p1 := []byte{5, 6, 7, 8}
	if err := os.WriteFile(filepath.Join(dir, "img.bin"), p0, 0600); err != nil {
		t.Fatal(err)
	}
	m := v2man("img.bin", 8, 4)
	h0, h1 := sha256.Sum256(p0), sha256.Sum256(p1)
	bf, err := Reconstruct(dir, m, [][32]byte{h0, h1}, 0)
	if err != nil || !bf.Has(0) || bf.Has(1) {
		t.Fatalf("short file: has0=%v has1=%v", bf.Has(0), bf.Has(1))
	}
}

func TestStore_CrashWithoutFsyncClearsDirty(t *testing.T) {
	dir := t.TempDir()
	data := bytesRepeat(8, 0xaa)
	if err := os.WriteFile(filepath.Join(dir, "img.bin"), data, 0600); err != nil {
		t.Fatal(err)
	}
	m := v2man("img.bin", 8, 8)
	sum := sha256.Sum256(data)
	st, err := NewStore(dir, m.ID, 1, 8)
	if err != nil {
		t.Fatal(err)
	}
	cache := NewBitfield(1)
	cache.Set(0) // lie: bit set as if complete
	if err := st.Save(cache, Sidecar{ManifestID: m.ID, PieceSize: 8, PieceCount: 1, FsyncGeneration: 2, DirtyFromPiece: 0}); err != nil {
		t.Fatal(err)
	}
	// Simulate crash-without-fsync by corrupting the file after Save claimed the bit.
	if err := os.WriteFile(filepath.Join(dir, "img.bin"), bytesRepeat(8, 0x00), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, sc, err := st.Load()
	if err != nil || !loaded.Has(0) {
		t.Fatal("cache should still claim have")
	}
	recon, err := Reconstruct(dir, m, [][32]byte{sum}, sc.DirtyFromPiece)
	if err != nil {
		t.Fatal(err)
	}
	OverlayCache(recon, loaded, sc.DirtyFromPiece) // dirtyFrom=0 → overlay nothing
	if recon.Has(0) {
		t.Fatal("reconstruct must clear the lie after crash")
	}
}

func TestStore_LoadTruncatedBitfieldAndIdentityMismatch(t *testing.T) {
	dir := t.TempDir()
	m := v2man("img.bin", 8, 8)
	st, err := NewStore(dir, m.ID, 1, 8)
	if err != nil {
		t.Fatal(err)
	}
	cache := NewBitfield(1)
	if err := st.Save(cache, Sidecar{ManifestID: m.ID, PieceSize: 8, PieceCount: 1}); err != nil {
		t.Fatal(err)
	}

	bfPath := filepath.Join(dir, stateDir, m.ID+".bitfield")
	if err := os.WriteFile(bfPath, []byte{}, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Load(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("truncated bitfield: err=%v, want ErrInvalidState", err)
	}

	if err := st.Save(cache, Sidecar{ManifestID: m.ID, PieceSize: 8, PieceCount: 1}); err != nil {
		t.Fatal(err)
	}
	scPath := filepath.Join(dir, stateDir, m.ID+".sidecar.json")
	bad, err := json.Marshal(Sidecar{ManifestID: "other-id", PieceSize: 8, PieceCount: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scPath, bad, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Load(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("wrong manifest_id: err=%v, want ErrInvalidState", err)
	}

	bad, err = json.Marshal(Sidecar{ManifestID: m.ID, PieceSize: 4, PieceCount: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scPath, bad, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Load(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("wrong piece_size: err=%v, want ErrInvalidState", err)
	}

	bad, err = json.Marshal(Sidecar{ManifestID: m.ID, PieceSize: 8, PieceCount: 99})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scPath, bad, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Load(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("wrong piece_count: err=%v, want ErrInvalidState", err)
	}
}

func v2man(path string, size, piece int64) *manifest.Manifest {
	m := manifest.NewManifest()
	m.PieceSize = piece
	m.BlockSize = piece
	m.Created = time.Now()
	m.AddFile(manifest.FileMeta{Path: path, Size: size, Mode: 0644, ModTime: time.Now()})
	return m
}

func bytesRepeat(n int, b byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}
