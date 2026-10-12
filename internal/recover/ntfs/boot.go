// Package ntfs implements minimal NTFS parsing for forensic recovery:
// boot sector parsing, MFT extraction, and deleted file entry analysis.
package ntfs

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
)

const (
	MaxClusterSize   = 64 << 10 // 64 KiB
	MinMFTRecordSize = 1024
	MaxMFTRecordSize = 4096
)

// BootSector holds parsed NTFS boot sector fields.
type BootSector struct {
	OEMName           string
	BytesPerSector    uint16
	SectorsPerCluster uint8
	TotalSectors      uint64
	MFTClusterNumber  uint64
	MFTMirrCluster    uint64
	ClustersPerMFTRec int8 // If negative, MFT record size = 2^|val|
	ClustersPerIdxBuf int8
	VolumeSerial      uint64

	// Derived
	ClusterSize   uint32 // BytesPerSector * SectorsPerCluster
	MFTRecordSize uint32 // Typically 1024
	MFTByteOffset uint64 // MFTClusterNumber * ClusterSize
}

// ParseBootSector reads and parses the NTFS boot sector from a volume reader.
// The reader must be positioned at the start of the volume (sector 0).
func ParseBootSector(r io.Reader) (*BootSector, error) {
	buf := make([]byte, 512)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("failed to read boot sector: %w", err)
	}

	// Validate NTFS signature at offset 3
	oem := string(buf[3:11])
	if oem != "NTFS    " {
		return nil, fmt.Errorf("not an NTFS volume (OEM: %q)", oem)
	}

	bs := &BootSector{
		OEMName:           oem,
		BytesPerSector:    binary.LittleEndian.Uint16(buf[0x0B:0x0D]),
		SectorsPerCluster: buf[0x0D],
		TotalSectors:      binary.LittleEndian.Uint64(buf[0x28:0x30]),
		MFTClusterNumber:  binary.LittleEndian.Uint64(buf[0x30:0x38]),
		MFTMirrCluster:    binary.LittleEndian.Uint64(buf[0x38:0x40]),
		ClustersPerMFTRec: int8(buf[0x40]),
		ClustersPerIdxBuf: int8(buf[0x44]),
		VolumeSerial:      binary.LittleEndian.Uint64(buf[0x48:0x50]),
	}

	if bs.BytesPerSector == 0 || bs.BytesPerSector%512 != 0 {
		return nil, fmt.Errorf("invalid bytes per sector: %d", bs.BytesPerSector)
	}
	if bs.SectorsPerCluster == 0 {
		return nil, fmt.Errorf("invalid sectors per cluster: %d", bs.SectorsPerCluster)
	}
	if bs.BytesPerSector > 4096 || bs.SectorsPerCluster > 128 {
		return nil, fmt.Errorf("implausible NTFS geometry")
	}

	bs.ClusterSize = uint32(bs.BytesPerSector) * uint32(bs.SectorsPerCluster)
	if bs.ClusterSize == 0 || bs.ClusterSize > MaxClusterSize {
		return nil, fmt.Errorf("invalid cluster size")
	}

	if bs.ClustersPerMFTRec < 0 {
		shift := uint(-bs.ClustersPerMFTRec)
		if shift >= 32 {
			return nil, fmt.Errorf("invalid MFT record size")
		}
		bs.MFTRecordSize = 1 << shift
	} else {
		rec := uint32(bs.ClustersPerMFTRec)
		if rec > 0 && bs.ClusterSize > math.MaxUint32/rec {
			return nil, fmt.Errorf("invalid MFT record size")
		}
		bs.MFTRecordSize = rec * bs.ClusterSize
	}
	if bs.MFTRecordSize < MinMFTRecordSize || bs.MFTRecordSize > MaxMFTRecordSize {
		return nil, fmt.Errorf("invalid MFT record size")
	}

	bs.MFTByteOffset = bs.MFTClusterNumber * uint64(bs.ClusterSize)

	return bs, nil
}

// MFTSize estimates the MFT size by reading the $MFT's own data runs.
// volumeRS must be a ReadSeeker positioned at the volume start.
// Returns the total size in bytes of the $MFT file.
func MFTSize(volumeRS io.ReadSeeker, bs *BootSector) (int64, error) {
	// Seek to MFT start
	if _, err := volumeRS.Seek(int64(bs.MFTByteOffset), io.SeekStart); err != nil {
		return 0, fmt.Errorf("failed to seek to MFT: %w", err)
	}

	// Read the first MFT record (entry 0 = $MFT itself)
	rec := make([]byte, bs.MFTRecordSize)
	if _, err := io.ReadFull(volumeRS, rec); err != nil {
		return 0, fmt.Errorf("failed to read $MFT record: %w", err)
	}

	entry, err := ParseMFTEntry(rec)
	if err != nil {
		return 0, fmt.Errorf("failed to parse $MFT entry: %w", err)
	}

	// Find the $DATA attribute (type 0x80) — its data runs describe
	// where all of $MFT lives on disk.
	for _, attr := range entry.Attributes {
		if attr.Type == AttrData {
			if attr.NonResident {
				return int64(attr.DataSize), nil
			}
			// Resident $DATA on $MFT would be unusual but handle it
			return int64(len(attr.ResidentData)), nil
		}
	}

	return 0, fmt.Errorf("$MFT entry has no $DATA attribute")
}
