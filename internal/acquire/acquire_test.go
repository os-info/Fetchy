//go:build linux

package acquire

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/os-info/Fetchy/internal/hash"
)

func TestLocalAcquisition_FullPipeline(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a 256KB "disk"
	fakeDiskPath := filepath.Join(tmpDir, "fake.disk")
	diskData := make([]byte, 256*1024)
	rand.Read(diskData)
	os.WriteFile(fakeDiskPath, diskData, 0644)

	// Open directly as a linuxDiskReader (bypassing block-device check)
	// because tests use regular files, not actual block devices.
	f, err := os.OpenFile(fakeDiskPath, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	reader := &linuxDiskReader{
		file:      f,
		sizeBytes: int64(len(diskData)),
		readSize:  512,
		info: DiskInfo{
			Path:       fakeDiskPath,
			SizeBytes:  int64(len(diskData)),
			SectorSize: 512,
		},
	}

	// Hash while reading
	hasher := hash.NewMultiHasher()
	hashReader := hasher.Reader(reader)

	// Write to output image
	outputPath := filepath.Join(tmpDir, "output.img")
	outFile, err := os.Create(outputPath)
	if err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 4096)
	var totalWritten int64
	for {
		n, err := hashReader.Read(buf)
		if n > 0 {
			outFile.Write(buf[:n])
			totalWritten += int64(n)
		}
		if err != nil {
			break
		}
	}
	outFile.Close()
	reader.Close()

	// Verify size
	if totalWritten != int64(len(diskData)) {
		t.Errorf("wrote %d, want %d", totalWritten, len(diskData))
	}

	// Verify hashes
	result := hasher.Finish()
	if result.MD5 == "" || result.SHA1 == "" || result.SHA256 == "" {
		t.Error("expected non-empty hashes")
	}
	if result.BytesHashed != int64(len(diskData)) {
		t.Errorf("hashed %d, want %d", result.BytesHashed, len(diskData))
	}

	// Verify output matches input
	outputData, _ := os.ReadFile(outputPath)
	if len(outputData) != len(diskData) {
		t.Errorf("output size %d != input size %d", len(outputData), len(diskData))
	}

	// Generate report
	report := NewReport(CaseInfo{CaseNumber: "TEST-001", Examiner: "Test"})
	report.SourceDevice = reader.Info()
	report.Hashes = result
	report.Format = "raw"
	report.Profile = ProfileFullDisk

	reportPath := filepath.Join(tmpDir, "output.img.report.json")
	if err := report.SaveJSON(reportPath); err != nil {
		t.Fatalf("failed to save report: %v", err)
	}

	// Verify report file exists
	if _, err := os.Stat(reportPath); err != nil {
		t.Errorf("report not created: %v", err)
	}

	// Test HTML report
	htmlPath := filepath.Join(tmpDir, "output.img.report.html")
	if err := report.SaveHTML(htmlPath); err != nil {
		t.Fatalf("failed to save HTML report: %v", err)
	}
	if _, err := os.Stat(htmlPath); err != nil {
		t.Errorf("HTML report not created: %v", err)
	}
}
