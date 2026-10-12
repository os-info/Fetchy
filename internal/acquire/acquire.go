package acquire

import "io"

// Profile defines what to collect
type Profile string

const (
	ProfileFullDisk Profile = "full-disk"
	ProfileTriage   Profile = "triage"
	ProfileMemory   Profile = "memory"
	ProfileAll      Profile = "all"
	ProfileRecover  Profile = "recover"
)

// CaseInfo holds forensic case metadata
type CaseInfo struct {
	CaseNumber     string `json:"case_number"`
	EvidenceNumber string `json:"evidence_number"`
	Examiner       string `json:"examiner"`
	Organization   string `json:"organization"`
	Notes          string `json:"notes,omitempty"`
}

// DiskInfo describes a physical disk
type DiskInfo struct {
	Path             string          `json:"path"`
	Model            string          `json:"model"`
	Serial           string          `json:"serial"`
	Firmware         string          `json:"firmware,omitempty"`
	SizeBytes        int64           `json:"size_bytes"`
	SectorSize       int             `json:"sector_size"`
	Removable        bool            `json:"removable"`
	Partitions       []PartitionInfo `json:"partitions,omitempty"`
	EncryptionStatus string          `json:"encryption_status,omitempty"`
}

// PartitionInfo describes a partition
type PartitionInfo struct {
	Index       int    `json:"index"`
	Label       string `json:"label,omitempty"`
	FSType      string `json:"fs_type,omitempty"`
	SizeBytes   int64  `json:"size_bytes"`
	StartByte   int64  `json:"start_byte"`
	Encrypted   bool   `json:"encrypted"`
	MountPoint  string `json:"mount_point,omitempty"`
	DriveLetter string `json:"drive_letter,omitempty"` // Windows only (e.g. "C:")
}

// BadSector records a failed read
type BadSector struct {
	OffsetBytes int64  `json:"offset_bytes"`
	SizeBytes   int64  `json:"size_bytes"`
	Error       string `json:"error"`
}

// DiskReader provides read-only access to a raw disk
type DiskReader interface {
	io.ReadCloser
	Info() DiskInfo
	SizeBytes() int64
	BadSectors() []BadSector
}
