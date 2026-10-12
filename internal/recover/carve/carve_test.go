package carve

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestMatchBytes(t *testing.T) {
	data := []byte{0x21, 0x42, 0x44, 0x4E, 0x00, 0x01}
	pattern := []byte("!BDN")
	if !matchBytes(data, pattern) {
		t.Error("expected match for PST header")
	}

	if matchBytes(data[:2], pattern) {
		t.Error("expected no match for short data")
	}
}

func TestBuiltinSignatures(t *testing.T) {
	sigs := BuiltinSignatures()
	if len(sigs) < 5 {
		t.Errorf("expected at least 5 builtin signatures, got %d", len(sigs))
	}

	// Verify PST signature
	var found bool
	for _, s := range sigs {
		if s.Name == "PST" {
			found = true
			if string(s.Header) != "!BDN" {
				t.Errorf("PST header = %q, want %q", s.Header, "!BDN")
			}
		}
	}
	if !found {
		t.Error("PST signature not found in builtins")
	}
}

func TestSignaturesByExtension(t *testing.T) {
	all := BuiltinSignatures()
	filtered := SignaturesByExtension(all, []string{".pst", ".evtx"})

	// Should get PST, OST (same header), and EVTX
	if len(filtered) < 2 {
		t.Errorf("expected at least 2 signatures for .pst/.evtx, got %d", len(filtered))
	}

	names := make(map[string]bool)
	for _, s := range filtered {
		names[s.Name] = true
	}
	if !names["PST"] {
		t.Error("expected PST in filtered results")
	}
	if !names["EVTX"] {
		t.Error("expected EVTX in filtered results")
	}
}

func TestScannerFindsHeader(t *testing.T) {
	// Build a fake disk with a PST file at a known offset
	diskSize := 1024 * 1024 // 1 MB
	disk := make([]byte, diskSize)

	// Place PST header at sector-aligned offset (512 * 100 = 51200)
	pstOffset := 512 * 100
	copy(disk[pstOffset:], "!BDN") // PST magic

	reader := bytes.NewReader(disk)
	sigs := SignaturesByExtension(BuiltinSignatures(), []string{".pst"})

	scanner := NewScanner(reader, Config{
		Signatures: sigs,
		MaxHits:    10,
	})

	hits, err := scanner.Scan()
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if len(hits) == 0 {
		t.Fatal("expected at least 1 hit")
	}

	if hits[0].DiskOffset != int64(pstOffset) {
		t.Errorf("hit offset = %d, want %d", hits[0].DiskOffset, pstOffset)
	}
	if hits[0].Signature.Name != "PST" && hits[0].Signature.Name != "OST" {
		t.Errorf("hit name = %q, want PST or OST", hits[0].Signature.Name)
	}
}

func TestScannerWithFooter(t *testing.T) {
	diskSize := 1024 * 1024
	disk := make([]byte, diskSize)

	// Place PDF at sector 10
	pdfOffset := 512 * 10
	copy(disk[pdfOffset:], "%PDF-1.4 test content here")
	// Place footer
	footerOffset := pdfOffset + 5000
	copy(disk[footerOffset:], "%%EOF")

	reader := bytes.NewReader(disk)
	sigs := SignaturesByExtension(BuiltinSignatures(), []string{".pdf"})

	scanner := NewScanner(reader, Config{
		Signatures: sigs,
		MaxHits:    10,
	})

	hits, err := scanner.Scan()
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if len(hits) == 0 {
		t.Fatal("expected at least 1 PDF hit")
	}

	expectedSize := int64(footerOffset - pdfOffset + 5) // 5 = len("%%EOF")
	if hits[0].Size != expectedSize {
		t.Errorf("hit size = %d, want %d", hits[0].Size, expectedSize)
	}
}

func TestScannerCarve(t *testing.T) {
	diskSize := 1024 * 1024
	disk := make([]byte, diskSize)

	// Place EVTX at sector 20
	evtxOffset := 512 * 20
	copy(disk[evtxOffset:], "ElfFile\x00")
	// Write some identifiable data
	for i := 8; i < 4096; i++ {
		disk[evtxOffset+i] = byte(i % 256)
	}

	reader := bytes.NewReader(disk)
	outDir := t.TempDir()
	sigs := SignaturesByExtension(BuiltinSignatures(), []string{".evtx"})

	scanner := NewScanner(reader, Config{
		Signatures: sigs,
		OutputDir:  outDir,
		CarveFiles: true,
		MaxHits:    1,
	})

	hits, err := scanner.Scan()
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if len(hits) == 0 {
		t.Fatal("expected at least 1 hit")
	}

	if !hits[0].Recovered {
		t.Error("expected hit to be marked as recovered")
	}
	if hits[0].OutputPath == "" {
		t.Error("expected output path to be set")
	}

	// Verify the carved file exists and starts with the EVTX header
	carved, err := os.ReadFile(hits[0].OutputPath)
	if err != nil {
		t.Fatalf("failed to read carved file: %v", err)
	}
	if !bytes.HasPrefix(carved, []byte("ElfFile\x00")) {
		t.Error("carved file doesn't start with EVTX header")
	}
}

func TestScannerScanRange(t *testing.T) {
	diskSize := 1024 * 1024
	disk := make([]byte, diskSize)

	// Place PST at two locations
	copy(disk[512*10:], "!BDN")  // offset 5120
	copy(disk[512*200:], "!BDN") // offset 102400

	reader := bytes.NewReader(disk)
	sigs := SignaturesByExtension(BuiltinSignatures(), []string{".pst"})

	// Scan only the second half
	scanner := NewScanner(reader, Config{
		Signatures: sigs,
		ScanStart:  512 * 100, // Start at sector 100
		MaxHits:    10,
	})

	hits, err := scanner.Scan()
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	// Should only find the second one
	if len(hits) != 2 { // PST + OST share magic, so 2 per location
		// Actually both PST and OST have the same header
		for _, h := range hits {
			if h.DiskOffset < 512*100 {
				t.Errorf("found hit at offset %d, which is before scan start", h.DiskOffset)
			}
		}
	}
}

func TestPSTSize(t *testing.T) {
	// Build a minimal Unicode PST header
	header := make([]byte, 564)
	copy(header[0:4], "!BDN")
	// wVer = 23 (Unicode PST)
	header[10] = 23
	header[11] = 0
	// File size at offset 184 = 1048576 (1 MB)
	header[184] = 0x00
	header[185] = 0x00
	header[186] = 0x10
	header[187] = 0x00
	header[188] = 0x00
	header[189] = 0x00
	header[190] = 0x00
	header[191] = 0x00

	reader := bytes.NewReader(header)
	size, err := PSTSize(reader)
	if err != nil {
		t.Fatalf("PSTSize failed: %v", err)
	}

	if size != 1048576 {
		t.Errorf("PSTSize = %d, want 1048576", size)
	}
}

func TestScannerOnHitCallback(t *testing.T) {
	diskSize := 1024 * 1024
	disk := make([]byte, diskSize)
	copy(disk[512*5:], "%PDF-1.7")

	reader := bytes.NewReader(disk)
	sigs := SignaturesByExtension(BuiltinSignatures(), []string{".pdf"})

	var callbackHits []Hit
	scanner := NewScanner(reader, Config{
		Signatures: sigs,
		MaxHits:    5,
		OnHit: func(hit Hit) {
			callbackHits = append(callbackHits, hit)
		},
	})

	hits, err := scanner.Scan()
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if len(callbackHits) != len(hits) {
		t.Errorf("callback received %d hits, scan returned %d", len(callbackHits), len(hits))
	}
}

func TestCarveToFile(t *testing.T) {
	diskSize := 512 * 1024
	disk := make([]byte, diskSize)

	// Place a SQLite DB header at sector 4
	sqliteOffset := 512 * 4
	copy(disk[sqliteOffset:], "SQLite format 3\x00")
	// Fill with identifiable data
	for i := 16; i < 8192; i++ {
		disk[sqliteOffset+i] = byte(i % 200)
	}

	reader := bytes.NewReader(disk)
	outDir := t.TempDir()
	sigs := SignaturesByExtension(BuiltinSignatures(), []string{".db"})

	scanner := NewScanner(reader, Config{
		Signatures: sigs,
		OutputDir:  outDir,
		CarveFiles: true,
		MaxHits:    1,
	})

	hits, err := scanner.Scan()
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if len(hits) == 0 {
		t.Fatal("expected at least 1 hit")
	}

	// Check file was created
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("no files carved to output directory")
	}

	// Verify first carved file
	carved, _ := os.ReadFile(filepath.Join(outDir, entries[0].Name()))
	if !bytes.HasPrefix(carved, []byte("SQLite format 3\x00")) {
		t.Error("carved file doesn't start with SQLite header")
	}
}
