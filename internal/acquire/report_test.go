package acquire

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
)

func TestAcquisitionReport_JSON(t *testing.T) {
	report := NewReport(CaseInfo{
		CaseNumber:   "2026-001",
		Examiner:     "J. Smith",
		Organization: "Acme Forensics",
	})
	report.SourceDevice = DiskInfo{
		Path:      "/dev/sda",
		Model:     "WDC WD10EZEX",
		Serial:    "WD-12345",
		SizeBytes: 1000204886016,
	}
	report.StartTime = time.Date(2026, 3, 6, 14, 0, 0, 0, time.UTC)
	report.EndTime = time.Date(2026, 3, 6, 22, 0, 0, 0, time.UTC)
	report.Hashes = hash.HashResult{
		MD5:    "d41d8cd98f00b204e9800998ecf8427e",
		SHA1:   "da39a3ee5e6b4b0d3255bfef95601890afd80709",
		SHA256: "e3b0c44298fc1c149afbf4c8996fb924",
	}
	report.Format = "raw"
	report.Profile = ProfileFullDisk

	data, err := report.ToJSON()
	if err != nil {
		t.Fatal(err)
	}

	var parsed AcquisitionReport
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}

	if parsed.CaseInfo.CaseNumber != "2026-001" {
		t.Errorf("case number: got %s", parsed.CaseInfo.CaseNumber)
	}
	if parsed.SourceDevice.Serial != "WD-12345" {
		t.Errorf("serial: got %s", parsed.SourceDevice.Serial)
	}
}

func TestAcquisitionReport_SavePDF(t *testing.T) {
	report := NewReport(CaseInfo{
		CaseNumber:   "PDF-TEST-001",
		Examiner:     "Jane Doe",
		Organization: "Forensics Lab",
		Notes:        "Testing PDF generation",
	})
	report.SourceDevice = DiskInfo{
		Path:             "/dev/sda",
		Model:            "Samsung SSD 870",
		Serial:           "S123456",
		SizeBytes:        500107862016,
		SectorSize:       512,
		EncryptionStatus: "None",
	}
	report.StartTime = time.Date(2026, 3, 6, 10, 0, 0, 0, time.UTC)
	report.EndTime = time.Date(2026, 3, 6, 12, 0, 0, 0, time.UTC)
	report.Hashes = hash.HashResult{
		MD5:    "d41d8cd98f00b204e9800998ecf8427e",
		SHA1:   "da39a3ee5e6b4b0d3255bfef95601890afd80709",
		SHA256: "e3b0c44298fc1c149afbf4c8996fb924",
	}
	report.Format = "raw"
	report.Profile = ProfileFullDisk
	report.BadSectors = []BadSector{{OffsetBytes: 1024, SizeBytes: 512, Error: "I/O error"}}
	report.Errors = []string{"Minor read warning"}

	dir := t.TempDir()
	pdfPath := dir + "/test-report.pdf"

	if err := report.SavePDF(pdfPath); err != nil {
		t.Fatalf("SavePDF: %v", err)
	}

	// Verify the file exists and has content
	info, err := os.Stat(pdfPath)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Size() < 100 {
		t.Errorf("PDF too small: %d bytes", info.Size())
	}
	// Verify 0600 permissions
	if info.Mode().Perm() != 0600 {
		t.Errorf("PDF permissions: %o, want 0600", info.Mode().Perm())
	}
}

func TestAcquisitionReport_SaveHTML_LegacyHashLabels(t *testing.T) {
	report := NewReport(CaseInfo{CaseNumber: "HTML-HASH-001"})
	report.Hashes = hash.HashResult{
		MD5:    "d41d8cd98f00b204e9800998ecf8427e",
		SHA1:   "da39a3ee5e6b4b0d3255bfef95601890afd80709",
		SHA256: "e3b0c44298fc1c149afbf4c8996fb924",
	}
	dir := t.TempDir()
	path := dir + "/test-report.html"
	if err := report.SaveHTML(path); err != nil {
		t.Fatalf("SaveHTML: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	for _, want := range []string{
		"SHA-256 (authoritative)",
		"MD5 (legacy, not for identity)",
		"SHA-1 (legacy)",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
}
