package ntfs

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"math/bits"
	"strings"
	"unicode/utf16"
)

// DefaultMaxRecoverBytes is the RecoverFile cap when maxBytes is 0 or unset (1 TiB).
const DefaultMaxRecoverBytes int64 = 1 << 40

// Attribute type constants
const (
	AttrStandardInfo uint32 = 0x10
	AttrFileName     uint32 = 0x30
	AttrData         uint32 = 0x80
	AttrIndexRoot    uint32 = 0x90
	AttrIndexAlloc   uint32 = 0xA0
	AttrEnd          uint32 = 0xFFFFFFFF

	// MFT entry flags
	FlagInUse     uint16 = 0x01
	FlagDirectory uint16 = 0x02

	// File name namespace
	NamespacePosix uint8 = 0
	NamespaceWin32 uint8 = 1
	NamespaceDOS   uint8 = 2
	NamespaceBoth  uint8 = 3 // Win32 + DOS
)

// DataRun describes a contiguous range of clusters on disk.
type DataRun struct {
	OffsetCluster int64 // Absolute cluster offset on volume (VCN-based, accumulated)
	LengthCluster int64 // Number of clusters in this run
	Sparse        bool  // True if this is a sparse/hole run (offset == 0 in encoding)
}

// Attribute holds a parsed MFT attribute.
type Attribute struct {
	Type         uint32
	Name         string
	NonResident  bool
	Flags        uint16
	DataSize     uint64 // For non-resident: actual data size
	AllocSize    uint64 // For non-resident: allocated size on disk
	DataRuns     []DataRun
	ResidentData []byte // For resident attributes
}

// MFTEntry holds a parsed MFT file record.
type MFTEntry struct {
	RecordNumber uint32
	Flags        uint16
	InUse        bool
	IsDirectory  bool
	Attributes   []Attribute
	FileName     string    // Best filename found (Win32 > Both > DOS > Posix)
	ParentRef    uint64    // Parent directory MFT reference
	FileSize     int64     // From $DATA attribute
	DataRuns     []DataRun // From $DATA attribute (non-resident)
}

// ParseMFTEntry parses a single MFT record from raw bytes.
func ParseMFTEntry(data []byte) (*MFTEntry, error) {
	if len(data) < 48 {
		return nil, fmt.Errorf("MFT record too small: %d bytes", len(data))
	}

	// Check FILE signature
	sig := string(data[0:4])
	if sig != "FILE" {
		return nil, fmt.Errorf("invalid MFT signature: %q", sig)
	}

	// Apply fixup array to correct multi-sector records
	if err := applyFixups(data); err != nil {
		return nil, fmt.Errorf("fixup failed: %w", err)
	}

	entry := &MFTEntry{
		Flags:        binary.LittleEndian.Uint16(data[0x16:0x18]),
		RecordNumber: binary.LittleEndian.Uint32(data[0x2C:0x30]),
	}
	entry.InUse = entry.Flags&FlagInUse != 0
	entry.IsDirectory = entry.Flags&FlagDirectory != 0

	// Walk attributes
	attrOffset := binary.LittleEndian.Uint16(data[0x14:0x16])
	pos := int(attrOffset)

	var bestNamePriority int // Higher = better: Win32(3) > Both(2) > Posix(1) > DOS(0)

	for pos+8 <= len(data) {
		attrType := binary.LittleEndian.Uint32(data[pos : pos+4])
		if attrType == AttrEnd || attrType == 0 {
			break
		}

		attrLen := binary.LittleEndian.Uint32(data[pos+4 : pos+8])
		if attrLen < 16 || pos+int(attrLen) > len(data) {
			break
		}

		attr, err := parseAttribute(data[pos : pos+int(attrLen)])
		if err == nil {
			entry.Attributes = append(entry.Attributes, *attr)

			// Extract filename from FILENAME attribute
			if attr.Type == AttrFileName && !attr.NonResident && len(attr.ResidentData) >= 66 {
				nameData := attr.ResidentData
				parentRef := binary.LittleEndian.Uint64(nameData[0:8]) & 0x0000FFFFFFFFFFFF
				namespace := nameData[0x41]
				nameLen := nameData[0x40]
				if int(0x42+nameLen*2) <= len(nameData) {
					name := decodeUTF16(nameData[0x42 : 0x42+int(nameLen)*2])

					priority := 0
					switch namespace {
					case NamespaceWin32:
						priority = 3
					case NamespaceBoth:
						priority = 2
					case NamespacePosix:
						priority = 1
					case NamespaceDOS:
						priority = 0
					}

					if priority >= bestNamePriority {
						entry.FileName = name
						entry.ParentRef = parentRef
						bestNamePriority = priority
					}
				}
			}

			// Extract file size and data runs from DATA attribute
			if attr.Type == AttrData && attr.Name == "" { // Default (unnamed) $DATA stream
				if attr.NonResident {
					entry.FileSize = int64(attr.DataSize)
					entry.DataRuns = attr.DataRuns
				} else {
					entry.FileSize = int64(len(attr.ResidentData))
				}
			}
		}

		pos += int(attrLen)
	}

	return entry, nil
}

// parseAttribute parses a single attribute from raw bytes.
func parseAttribute(data []byte) (*Attribute, error) {
	if len(data) < 16 {
		return nil, fmt.Errorf("attribute too small")
	}

	attr := &Attribute{
		Type:        binary.LittleEndian.Uint32(data[0:4]),
		NonResident: data[8] != 0,
		Flags:       binary.LittleEndian.Uint16(data[0x0C:0x0E]),
	}

	// Attribute name
	nameLen := data[9]
	nameOffset := binary.LittleEndian.Uint16(data[0x0A:0x0C])
	if nameLen > 0 && int(nameOffset)+int(nameLen)*2 <= len(data) {
		attr.Name = decodeUTF16(data[nameOffset : int(nameOffset)+int(nameLen)*2])
	}

	if attr.NonResident {
		if len(data) < 64 {
			return nil, fmt.Errorf("non-resident attribute too small")
		}
		attr.AllocSize = binary.LittleEndian.Uint64(data[0x28:0x30])
		attr.DataSize = binary.LittleEndian.Uint64(data[0x30:0x38])

		// Parse data runs
		runOffset := binary.LittleEndian.Uint16(data[0x20:0x22])
		if int(runOffset) < len(data) {
			attr.DataRuns = parseDataRuns(data[runOffset:])
		}
	} else {
		// Resident
		if len(data) < 24 {
			return nil, fmt.Errorf("resident attribute too small")
		}
		contentSize := binary.LittleEndian.Uint32(data[0x10:0x14])
		contentOffset := binary.LittleEndian.Uint16(data[0x14:0x16])
		end := int(contentOffset) + int(contentSize)
		if end <= len(data) {
			attr.ResidentData = make([]byte, contentSize)
			copy(attr.ResidentData, data[contentOffset:end])
		}
	}

	return attr, nil
}

// parseDataRuns decodes NTFS data run encoding.
// Each run is: header byte (length/offset nibble sizes), then length bytes, then offset bytes.
// Offsets are signed and relative to the previous run's offset.
func parseDataRuns(data []byte) []DataRun {
	var runs []DataRun
	var prevOffset int64
	pos := 0

	for pos < len(data) {
		header := data[pos]
		if header == 0 {
			break
		}
		pos++

		lengthSize := int(header & 0x0F)
		offsetSize := int(header >> 4)

		if pos+lengthSize+offsetSize > len(data) {
			break
		}

		// Read length (unsigned)
		var length int64
		for i := 0; i < lengthSize; i++ {
			length |= int64(data[pos+i]) << (uint(i) * 8)
		}
		pos += lengthSize

		// Read offset (signed, relative to previous)
		var offset int64
		if offsetSize > 0 {
			for i := 0; i < offsetSize; i++ {
				offset |= int64(data[pos+i]) << (uint(i) * 8)
			}
			// Sign-extend
			if data[pos+offsetSize-1]&0x80 != 0 {
				for i := offsetSize; i < 8; i++ {
					offset |= int64(0xFF) << (uint(i) * 8)
				}
			}
			pos += offsetSize
		}

		absOffset := prevOffset + offset
		sparse := offsetSize == 0

		runs = append(runs, DataRun{
			OffsetCluster: absOffset,
			LengthCluster: length,
			Sparse:        sparse,
		})

		if !sparse {
			prevOffset = absOffset
		}
	}

	return runs
}

// applyFixups corrects the multi-sector fixup values in an MFT record.
func applyFixups(data []byte) error {
	if len(data) < 48 {
		return fmt.Errorf("record too small for fixups")
	}

	fixupOffset := binary.LittleEndian.Uint16(data[0x04:0x06])
	fixupCount := binary.LittleEndian.Uint16(data[0x06:0x08]) // includes signature

	if fixupCount < 1 {
		return nil
	}

	end := int(fixupOffset) + int(fixupCount)*2
	if end > len(data) {
		return fmt.Errorf("fixup array extends beyond record")
	}

	signature := binary.LittleEndian.Uint16(data[fixupOffset : fixupOffset+2])

	// Each sector's last 2 bytes should match the signature
	for i := uint16(1); i < fixupCount; i++ {
		sectorEnd := int(i) * 512
		if sectorEnd+1 >= len(data) {
			break
		}
		actual := binary.LittleEndian.Uint16(data[sectorEnd-2 : sectorEnd])
		if actual != signature {
			return fmt.Errorf("fixup mismatch at sector %d: expected %04x, got %04x", i, signature, actual)
		}
		// Replace with saved value
		fixupVal := data[int(fixupOffset)+int(i)*2 : int(fixupOffset)+int(i)*2+2]
		data[sectorEnd-2] = fixupVal[0]
		data[sectorEnd-1] = fixupVal[1]
	}

	return nil
}

// decodeUTF16 converts a little-endian UTF-16 byte slice to a Go string.
func decodeUTF16(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u16))
}

// SearchDeleted holds criteria for searching deleted MFT entries.
type SearchDeleted struct {
	NameContains string   // Case-insensitive substring match on filename
	Extensions   []string // e.g. [".pst", ".ost"]
	MinSize      int64    // Minimum file size in bytes
}

// DeletedFile represents a recoverable deleted file found in the MFT.
type DeletedFile struct {
	MFTEntryIndex uint32
	FileName      string
	ParentRef     uint64
	FileSize      int64
	DataRuns      []DataRun
	Fragmented    bool // True if more than one data run
}

// ExtractMFT reads the entire $MFT from a volume and writes it to w.
// volumeRS must be seekable and positioned-capable.
// Returns the number of bytes written.
func ExtractMFT(volumeRS io.ReadSeeker, bs *BootSector, w io.Writer) (int64, error) {
	// Get MFT size from $MFT's own record
	mftSize, err := MFTSize(volumeRS, bs)
	if err != nil {
		return 0, err
	}

	// Read the $MFT entry again to get data runs
	if _, err := volumeRS.Seek(int64(bs.MFTByteOffset), io.SeekStart); err != nil {
		return 0, fmt.Errorf("failed to seek to MFT: %w", err)
	}

	rec := make([]byte, bs.MFTRecordSize)
	if _, err := io.ReadFull(volumeRS, rec); err != nil {
		return 0, fmt.Errorf("failed to read $MFT record: %w", err)
	}

	entry, err := ParseMFTEntry(rec)
	if err != nil {
		return 0, err
	}

	// Find $DATA runs
	var dataRuns []DataRun
	for _, attr := range entry.Attributes {
		if attr.Type == AttrData && attr.Name == "" && attr.NonResident {
			dataRuns = attr.DataRuns
			break
		}
	}

	if len(dataRuns) == 0 {
		return 0, fmt.Errorf("$MFT has no non-resident data runs")
	}

	// Read each data run and write to output
	var written int64
	remaining := mftSize
	buf := make([]byte, 1024*1024) // 1MB read buffer

	for _, run := range dataRuns {
		if remaining <= 0 {
			break
		}
		if run.Sparse {
			// Write zeros for sparse runs
			zeroLen := run.LengthCluster * int64(bs.ClusterSize)
			if zeroLen > remaining {
				zeroLen = remaining
			}
			zeros := make([]byte, 65536)
			for zeroLen > 0 {
				n := int64(len(zeros))
				if n > zeroLen {
					n = zeroLen
				}
				wn, err := w.Write(zeros[:n])
				if err != nil {
					return written, err
				}
				written += int64(wn)
				remaining -= int64(wn)
				zeroLen -= int64(wn)
			}
			continue
		}

		byteOffset := run.OffsetCluster * int64(bs.ClusterSize)
		runBytes := run.LengthCluster * int64(bs.ClusterSize)
		if runBytes > remaining {
			runBytes = remaining
		}

		if _, err := volumeRS.Seek(byteOffset, io.SeekStart); err != nil {
			return written, fmt.Errorf("seek failed at cluster %d: %w", run.OffsetCluster, err)
		}

		for runBytes > 0 {
			readSize := int64(len(buf))
			if readSize > runBytes {
				readSize = runBytes
			}
			n, err := io.ReadFull(volumeRS, buf[:readSize])
			if err != nil && n == 0 {
				return written, fmt.Errorf("read failed: %w", err)
			}
			wn, werr := w.Write(buf[:n])
			if werr != nil {
				return written, werr
			}
			written += int64(wn)
			remaining -= int64(wn)
			runBytes -= int64(n)
		}
	}

	return written, nil
}

// ScanDeletedEntries reads the MFT (from an extracted MFT file or stream)
// and returns all deleted entries matching the search criteria.
func ScanDeletedEntries(mftReader io.Reader, recordSize uint32, search SearchDeleted) ([]DeletedFile, error) {
	var results []DeletedFile
	rec := make([]byte, recordSize)
	var index uint32

	searchLower := strings.ToLower(search.NameContains)
	extMap := make(map[string]bool)
	for _, ext := range search.Extensions {
		extMap[strings.ToLower(ext)] = true
	}

	for {
		_, err := io.ReadFull(mftReader, rec)
		if err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			return results, fmt.Errorf("read error at entry %d: %w", index, err)
		}

		// Only parse records with FILE signature
		if string(rec[0:4]) != "FILE" {
			index++
			continue
		}

		entry, err := ParseMFTEntry(rec)
		if err != nil {
			index++
			continue
		}

		// We want deleted entries (not in use) that have a filename and data
		if entry.InUse {
			index++
			continue
		}
		if entry.FileName == "" || entry.FileSize <= 0 {
			index++
			continue
		}
		if entry.IsDirectory {
			index++
			continue
		}

		// Apply search filters
		nameLower := strings.ToLower(entry.FileName)

		if searchLower != "" && !strings.Contains(nameLower, searchLower) {
			index++
			continue
		}

		if len(extMap) > 0 {
			matched := false
			dotIdx := strings.LastIndex(nameLower, ".")
			if dotIdx >= 0 {
				ext := nameLower[dotIdx:]
				matched = extMap[ext]
			}
			if !matched {
				index++
				continue
			}
		}

		if search.MinSize > 0 && entry.FileSize < search.MinSize {
			index++
			continue
		}

		df := DeletedFile{
			MFTEntryIndex: index,
			FileName:      entry.FileName,
			ParentRef:     entry.ParentRef,
			FileSize:      entry.FileSize,
			DataRuns:      entry.DataRuns,
			Fragmented:    len(entry.DataRuns) > 1,
		}
		results = append(results, df)

		index++
	}

	return results, nil
}

// clusterBytes multiplies cluster count by cluster size and errors on overflow.
func clusterBytes(clusters int64, clusterSize uint32) (int64, error) {
	if clusters < 0 {
		return 0, fmt.Errorf("negative cluster count")
	}
	if clusterSize == 0 {
		return 0, fmt.Errorf("invalid cluster size")
	}
	hi, lo := bits.Mul64(uint64(clusters), uint64(clusterSize))
	if hi != 0 || lo > uint64(math.MaxInt64) {
		return 0, fmt.Errorf("cluster offset overflow")
	}
	return int64(lo), nil
}

// RecoverFile reads a deleted file's data runs from the volume and writes to w.
// This reads raw clusters — data may be partially overwritten.
// maxBytes caps df.FileSize; 0 means DefaultMaxRecoverBytes (1 TiB).
func RecoverFile(volumeRS io.ReadSeeker, bs *BootSector, df DeletedFile, w io.Writer, maxBytes int64) (int64, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxRecoverBytes
	}
	if df.FileSize < 0 || df.FileSize > maxBytes {
		return 0, fmt.Errorf("file %q size %d exceeds max %d bytes", df.FileName, df.FileSize, maxBytes)
	}
	if len(df.DataRuns) == 0 {
		return 0, fmt.Errorf("file %q has no data runs (may be resident or overwritten)", df.FileName)
	}

	var written int64
	remaining := df.FileSize
	buf := make([]byte, 1024*1024)

	for _, run := range df.DataRuns {
		if remaining <= 0 {
			break
		}

		if run.Sparse {
			zeroLen, err := clusterBytes(run.LengthCluster, bs.ClusterSize)
			if err != nil {
				return written, err
			}
			if zeroLen > remaining {
				zeroLen = remaining
			}
			zeros := make([]byte, 65536)
			for zeroLen > 0 {
				n := int64(len(zeros))
				if n > zeroLen {
					n = zeroLen
				}
				wn, err := w.Write(zeros[:n])
				if err != nil {
					return written, err
				}
				written += int64(wn)
				remaining -= int64(wn)
				zeroLen -= int64(wn)
			}
			continue
		}

		byteOffset, err := clusterBytes(run.OffsetCluster, bs.ClusterSize)
		if err != nil {
			return written, fmt.Errorf("seek failed: %w", err)
		}
		runBytes, err := clusterBytes(run.LengthCluster, bs.ClusterSize)
		if err != nil {
			return written, err
		}
		if runBytes > remaining {
			runBytes = remaining
		}

		if _, err := volumeRS.Seek(byteOffset, io.SeekStart); err != nil {
			return written, fmt.Errorf("seek failed: %w", err)
		}

		for runBytes > 0 {
			readSize := int64(len(buf))
			if readSize > runBytes {
				readSize = runBytes
			}
			n, err := io.ReadFull(volumeRS, buf[:readSize])
			if err != nil && n == 0 {
				return written, fmt.Errorf("read failed: %w", err)
			}
			wn, werr := w.Write(buf[:n])
			if werr != nil {
				return written, werr
			}
			written += int64(wn)
			remaining -= int64(wn)
			runBytes -= int64(n)
		}
	}

	return written, nil
}
