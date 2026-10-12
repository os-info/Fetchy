package acquire

import "testing"

func TestCaseInfo(t *testing.T) {
	ci := CaseInfo{
		CaseNumber:   "2026-001",
		Examiner:     "J. Smith",
		Organization: "Acme Forensics",
	}
	if ci.CaseNumber != "2026-001" {
		t.Error("CaseNumber not set")
	}
}

func TestDiskInfoSize(t *testing.T) {
	di := DiskInfo{
		Path:       "/dev/sda",
		SizeBytes:  500 * 1024 * 1024 * 1024, // 500GB
		SectorSize: 512,
	}
	if di.SizeBytes != 536870912000 {
		t.Errorf("unexpected size: %d", di.SizeBytes)
	}
}
