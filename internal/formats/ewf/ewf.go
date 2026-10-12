package ewf

import "encoding/binary"

// EWF file signature
var Signature = [8]byte{'E', 'V', 'F', 0x09, 0x0D, 0x0A, 0xFF, 0x00}

// Default chunk size for E01 (64 sectors = 32KB)
const DefaultChunkSize = 32 * 1024

// SectionDescriptor is the 76-byte section header
type SectionDescriptor struct {
	Type       [16]byte // section type string
	NextOffset uint64   // offset to next section
	Size       uint64   // section size (including descriptor)
	Padding    [40]byte // reserved
	Checksum   uint32   // CRC32 of this descriptor (first 72 bytes)
}

// ByteOrder for EWF format
var ByteOrder = binary.LittleEndian
