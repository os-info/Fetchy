package formats

import "io"

// FormatWriter writes forensic image data in a specific format
type FormatWriter interface {
	io.Writer
	// SetMetadata sets format-specific metadata (case info, device info, etc.)
	SetMetadata(key, value string)
	// Finalize writes any trailing data (checksums, headers) and closes all files.
	Finalize() error
	// BytesWritten returns total bytes of source data written
	BytesWritten() int64
}

// Common metadata keys
const (
	MetaCaseNumber     = "case_number"
	MetaEvidenceNumber = "evidence_number"
	MetaExaminer       = "examiner"
	MetaOrganization   = "organization"
	MetaNotes          = "notes"
	MetaDeviceSerial   = "device_serial"
	MetaDeviceModel    = "device_model"
	MetaAcquireDate    = "acquire_date"
)
