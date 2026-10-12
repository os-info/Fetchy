package ntfs

import (
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"strings"
	"testing"
)

// buildFakeBootSector creates a minimal NTFS boot sector for testing.
func buildFakeBootSector(bytesPerSector uint16, sectorsPerCluster uint8, mftCluster uint64) []byte {
	buf := make([]byte, 512)
	// Jump instruction
	buf[0] = 0xEB
	buf[1] = 0x52
	buf[2] = 0x90
	// OEM Name
	copy(buf[3:11], "NTFS    ")
	// Bytes per sector
	binary.LittleEndian.PutUint16(buf[0x0B:], bytesPerSector)
	// Sectors per cluster
	buf[0x0D] = sectorsPerCluster
	// Total sectors
	binary.LittleEndian.PutUint64(buf[0x28:], 1000000)
	// MFT cluster number
	binary.LittleEndian.PutUint64(buf[0x30:], mftCluster)
	// MFT mirror cluster
	binary.LittleEndian.PutUint64(buf[0x38:], mftCluster+100)
	// Clusters per MFT record: -10 means 2^10 = 1024
	buf[0x40] = 0xF6 // int8(-10) = 0xF6
	// Clusters per index buffer
	buf[0x44] = 0xF4 // int8(-12) = 0xF4
	// Volume serial
	binary.LittleEndian.PutUint64(buf[0x48:], 0x123456789ABCDEF0)

	return buf
}

func TestParseBootSector(t *testing.T) {
	data := buildFakeBootSector(512, 8, 100)
	r := bytes.NewReader(data)

	bs, err := ParseBootSector(r)
	if err != nil {
		t.Fatalf("ParseBootSector failed: %v", err)
	}

	if bs.BytesPerSector != 512 {
		t.Errorf("BytesPerSector = %d, want 512", bs.BytesPerSector)
	}
	if bs.SectorsPerCluster != 8 {
		t.Errorf("SectorsPerCluster = %d, want 8", bs.SectorsPerCluster)
	}
	if bs.ClusterSize != 4096 {
		t.Errorf("ClusterSize = %d, want 4096", bs.ClusterSize)
	}
	if bs.MFTClusterNumber != 100 {
		t.Errorf("MFTClusterNumber = %d, want 100", bs.MFTClusterNumber)
	}
	if bs.MFTRecordSize != 1024 {
		t.Errorf("MFTRecordSize = %d, want 1024", bs.MFTRecordSize)
	}
	if bs.MFTByteOffset != 100*4096 {
		t.Errorf("MFTByteOffset = %d, want %d", bs.MFTByteOffset, 100*4096)
	}
}

func TestParseBootSector_NotNTFS(t *testing.T) {
	data := make([]byte, 512)
	copy(data[3:11], "FAT32   ")
	_, err := ParseBootSector(bytes.NewReader(data))
	if err == nil {
		t.Fatal("expected error for non-NTFS volume")
	}
}

func TestParseBootSector_ImplausibleGeometry(t *testing.T) {
	data := buildFakeBootSector(8192, 8, 100)
	if _, err := ParseBootSector(bytes.NewReader(data)); err == nil {
		t.Fatal("expected error for bytes/sector > 4096")
	}
	data = buildFakeBootSector(512, 129, 100)
	if _, err := ParseBootSector(bytes.NewReader(data)); err == nil {
		t.Fatal("expected error for sectors/cluster > 128")
	}
	// 4096 * 128 = 512 KiB cluster, above MaxClusterSize
	data = buildFakeBootSector(4096, 128, 100)
	if _, err := ParseBootSector(bytes.NewReader(data)); err == nil {
		t.Fatal("expected error for cluster size > 64 KiB")
	}
}

// buildFakeMFTEntry creates a minimal MFT record with FILE signature and attributes.
func buildFakeMFTEntry(recordNum uint32, flags uint16, fileName string, fileSize int64, inUse bool) []byte {
	rec := make([]byte, 1024)

	// FILE signature
	copy(rec[0:4], "FILE")

	// Fixup offset and count (simple: no real fixups needed for <512 byte test)
	binary.LittleEndian.PutUint16(rec[0x04:], 0x30) // fixup offset
	binary.LittleEndian.PutUint16(rec[0x06:], 3)    // fixup entries (sig + 2 sectors)

	// Fixup array at offset 0x30
	binary.LittleEndian.PutUint16(rec[0x30:], 0x0000) // signature value
	binary.LittleEndian.PutUint16(rec[0x32:], 0x0000) // sector 1 saved value
	binary.LittleEndian.PutUint16(rec[0x34:], 0x0000) // sector 2 saved value

	// Make sector end bytes match signature (0x0000)
	binary.LittleEndian.PutUint16(rec[510:], 0x0000)

	// Flags
	entryFlags := flags
	if inUse {
		entryFlags |= FlagInUse
	}
	binary.LittleEndian.PutUint16(rec[0x16:], entryFlags)

	// First attribute offset
	attrStart := uint16(0x38)
	binary.LittleEndian.PutUint16(rec[0x14:], attrStart)

	// Used size and allocated size
	binary.LittleEndian.PutUint32(rec[0x18:], 1024) // used size
	binary.LittleEndian.PutUint32(rec[0x1C:], 1024) // allocated size

	// Record number
	binary.LittleEndian.PutUint32(rec[0x2C:], recordNum)

	pos := int(attrStart)

	// Build $FILE_NAME attribute (0x30) - resident
	if fileName != "" {
		fnData := buildFileNameAttr(fileName, fileSize)
		attrLen := 24 + len(fnData) // attribute header + resident data
		// Align to 8 bytes
		attrLen = (attrLen + 7) &^ 7

		// Attribute header
		binary.LittleEndian.PutUint32(rec[pos:], AttrFileName)      // type
		binary.LittleEndian.PutUint32(rec[pos+4:], uint32(attrLen)) // length
		rec[pos+8] = 0                                              // resident
		rec[pos+9] = 0                                              // name length
		binary.LittleEndian.PutUint16(rec[pos+0x0A:], 0)            // name offset
		binary.LittleEndian.PutUint16(rec[pos+0x0C:], 0)            // flags

		// Resident header
		binary.LittleEndian.PutUint32(rec[pos+0x10:], uint32(len(fnData))) // content size
		binary.LittleEndian.PutUint16(rec[pos+0x14:], 0x18)                // content offset

		copy(rec[pos+0x18:], fnData)
		pos += attrLen
	}

	// Build $DATA attribute (0x80) - non-resident with data runs
	if fileSize > 0 {
		// Data run: 1 run of clusters starting at cluster 500
		clusterSize := int64(4096)
		clusters := (fileSize + clusterSize - 1) / clusterSize

		// Build data run bytes: header=0x31 (1 byte length, 3 bytes offset)
		var runBytes []byte
		runBytes = append(runBytes, 0x31) // 1 byte for length, 3 bytes for offset (but we'll use 0x21 for simplicity)

		// Actually let's use 0x21: 1 byte length, 2 bytes offset
		runBytes = runBytes[:0]
		runBytes = append(runBytes, 0x21)           // header: lengthSize=1, offsetSize=2
		runBytes = append(runBytes, byte(clusters)) // length (1 byte)
		runBytes = append(runBytes, 0xF4, 0x01)     // offset = 500 (little-endian)
		runBytes = append(runBytes, 0x00)           // terminator

		dataRunOffset := uint16(0x40) // standard non-resident attr header size
		attrLen := int(dataRunOffset) + len(runBytes)
		attrLen = (attrLen + 7) &^ 7

		binary.LittleEndian.PutUint32(rec[pos:], AttrData)          // type
		binary.LittleEndian.PutUint32(rec[pos+4:], uint32(attrLen)) // length
		rec[pos+8] = 1                                              // non-resident
		rec[pos+9] = 0                                              // name length
		binary.LittleEndian.PutUint16(rec[pos+0x0A:], 0)            // name offset
		binary.LittleEndian.PutUint16(rec[pos+0x0C:], 0)            // flags

		// Non-resident fields
		binary.LittleEndian.PutUint16(rec[pos+0x20:], dataRunOffset)                        // data run offset
		binary.LittleEndian.PutUint64(rec[pos+0x28:], uint64(clusters)*uint64(clusterSize)) // alloc size
		binary.LittleEndian.PutUint64(rec[pos+0x30:], uint64(fileSize))                     // data size
		binary.LittleEndian.PutUint64(rec[pos+0x38:], uint64(fileSize))                     // initialized size

		copy(rec[pos+int(dataRunOffset):], runBytes)
		pos += attrLen
	}

	// End marker
	binary.LittleEndian.PutUint32(rec[pos:], AttrEnd)

	return rec
}

// buildFileNameAttr builds the content of a $FILE_NAME attribute.
func buildFileNameAttr(name string, fileSize int64) []byte {
	nameUTF16 := encodeUTF16(name)

	// Minimum 66 bytes + name
	data := make([]byte, 0x42+len(nameUTF16))
	// Parent directory reference (MFT entry 5 = root dir)
	binary.LittleEndian.PutUint64(data[0:], 5)
	// Allocated size
	binary.LittleEndian.PutUint64(data[0x28:], uint64(fileSize))
	// Real size
	binary.LittleEndian.PutUint64(data[0x30:], uint64(fileSize))
	// Name length in chars
	data[0x40] = byte(len(name))
	// Namespace: Win32
	data[0x41] = NamespaceWin32
	// Name in UTF-16LE
	copy(data[0x42:], nameUTF16)

	return data
}

func encodeUTF16(s string) []byte {
	var buf []byte
	for _, r := range s {
		b := make([]byte, 2)
		binary.LittleEndian.PutUint16(b, uint16(r))
		buf = append(buf, b...)
	}
	return buf
}

func TestParseMFTEntry_InUse(t *testing.T) {
	rec := buildFakeMFTEntry(42, 0, "test.txt", 8192, true)
	entry, err := ParseMFTEntry(rec)
	if err != nil {
		t.Fatalf("ParseMFTEntry failed: %v", err)
	}

	if !entry.InUse {
		t.Error("expected InUse=true")
	}
	if entry.FileName != "test.txt" {
		t.Errorf("FileName = %q, want %q", entry.FileName, "test.txt")
	}
	if entry.FileSize != 8192 {
		t.Errorf("FileSize = %d, want 8192", entry.FileSize)
	}
	if len(entry.DataRuns) != 1 {
		t.Fatalf("expected 1 data run, got %d", len(entry.DataRuns))
	}
	if entry.DataRuns[0].OffsetCluster != 500 {
		t.Errorf("DataRun offset = %d, want 500", entry.DataRuns[0].OffsetCluster)
	}
}

func TestParseMFTEntry_Deleted(t *testing.T) {
	rec := buildFakeMFTEntry(100, 0, "deleted.pst", 1048576, false)
	entry, err := ParseMFTEntry(rec)
	if err != nil {
		t.Fatalf("ParseMFTEntry failed: %v", err)
	}

	if entry.InUse {
		t.Error("expected InUse=false (deleted)")
	}
	if entry.FileName != "deleted.pst" {
		t.Errorf("FileName = %q, want %q", entry.FileName, "deleted.pst")
	}
	if entry.FileSize != 1048576 {
		t.Errorf("FileSize = %d, want 1048576", entry.FileSize)
	}
}

func TestScanDeletedEntries(t *testing.T) {
	// Build a fake MFT with 3 entries: one in-use, two deleted
	var mftBuf bytes.Buffer
	mftBuf.Write(buildFakeMFTEntry(0, 0, "$MFT", 3072, true))           // in-use
	mftBuf.Write(buildFakeMFTEntry(1, 0, "outlook.pst", 524288, false)) // deleted PST
	mftBuf.Write(buildFakeMFTEntry(2, 0, "notes.txt", 1024, false))     // deleted txt

	search := SearchDeleted{
		Extensions: []string{".pst"},
	}

	results, err := ScanDeletedEntries(&mftBuf, 1024, search)
	if err != nil {
		t.Fatalf("ScanDeletedEntries failed: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].FileName != "outlook.pst" {
		t.Errorf("FileName = %q, want %q", results[0].FileName, "outlook.pst")
	}
	if results[0].FileSize != 524288 {
		t.Errorf("FileSize = %d, want 524288", results[0].FileSize)
	}
}

func TestScanDeletedEntries_ByName(t *testing.T) {
	var mftBuf bytes.Buffer
	mftBuf.Write(buildFakeMFTEntry(0, 0, "readme.txt", 100, false))
	mftBuf.Write(buildFakeMFTEntry(1, 0, "Outlook2024.pst", 999999, false))
	mftBuf.Write(buildFakeMFTEntry(2, 0, "Archive.pst", 888888, false))

	search := SearchDeleted{
		NameContains: "outlook",
	}

	results, err := ScanDeletedEntries(&mftBuf, 1024, search)
	if err != nil {
		t.Fatalf("ScanDeletedEntries failed: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].FileName != "Outlook2024.pst" {
		t.Errorf("FileName = %q, want %q", results[0].FileName, "Outlook2024.pst")
	}
}

func TestParseDataRuns(t *testing.T) {
	// Two runs:
	// Run 1: 0x21, length=0x10, offset=0x01F4 (500)
	// Run 2: 0x21, length=0x08, offset=0x0100 (256, relative) -> abs 756
	data := []byte{
		0x21, 0x10, 0xF4, 0x01,
		0x21, 0x08, 0x00, 0x01,
		0x00,
	}

	runs := parseDataRuns(data)
	if len(runs) != 2 {
		t.Fatalf("expected 2 runs, got %d", len(runs))
	}

	if runs[0].OffsetCluster != 500 || runs[0].LengthCluster != 16 {
		t.Errorf("run 0: offset=%d length=%d, want 500/16", runs[0].OffsetCluster, runs[0].LengthCluster)
	}
	if runs[1].OffsetCluster != 756 || runs[1].LengthCluster != 8 {
		t.Errorf("run 1: offset=%d length=%d, want 756/8", runs[1].OffsetCluster, runs[1].LengthCluster)
	}
}

func TestDecodeUTF16(t *testing.T) {
	input := []byte{0x48, 0x00, 0x65, 0x00, 0x6C, 0x00, 0x6C, 0x00, 0x6F, 0x00}
	got := decodeUTF16(input)
	if got != "Hello" {
		t.Errorf("decodeUTF16 = %q, want %q", got, "Hello")
	}
}

func TestRecoverFile(t *testing.T) {
	// Create a fake "volume" with known data at cluster 500
	clusterSize := uint32(4096)
	volumeSize := int64(1000) * int64(clusterSize)
	volumeData := make([]byte, volumeSize)

	// Write known data at cluster 500
	offset := int64(500) * int64(clusterSize)
	testData := []byte("This is recovered PST file data that should appear in the output.")
	copy(volumeData[offset:], testData)

	vol := bytes.NewReader(volumeData)
	bs := &BootSector{ClusterSize: clusterSize}

	df := DeletedFile{
		FileName: "test.pst",
		FileSize: int64(len(testData)),
		DataRuns: []DataRun{
			{OffsetCluster: 500, LengthCluster: 1},
		},
	}

	var out bytes.Buffer
	written, err := RecoverFile(vol, bs, df, &out, DefaultMaxRecoverBytes)
	if err != nil {
		t.Fatalf("RecoverFile failed: %v", err)
	}

	if written != int64(len(testData)) {
		t.Errorf("written = %d, want %d", written, len(testData))
	}

	// The output should contain our test data (first N bytes)
	if !bytes.HasPrefix(out.Bytes(), testData) {
		t.Errorf("recovered data doesn't match: got %q", out.Bytes()[:min(len(out.Bytes()), 50)])
	}
}

func TestRecoverFile_RejectsHugeFileSize(t *testing.T) {
	bs := &BootSector{ClusterSize: 4096}
	df := DeletedFile{
		FileName: "huge.pst",
		FileSize: DefaultMaxRecoverBytes + 1,
		DataRuns: []DataRun{{OffsetCluster: 1, LengthCluster: 1}},
	}
	_, err := RecoverFile(bytes.NewReader(nil), bs, df, io.Discard, DefaultMaxRecoverBytes)
	if err == nil {
		t.Fatal("expected error for FileSize > maxBytes")
	}
	if !strings.Contains(err.Error(), "exceeds max") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRecoverFile_OverflowOffset(t *testing.T) {
	bs := &BootSector{ClusterSize: 4096}
	df := DeletedFile{
		FileName: "wrap.pst",
		FileSize: 100,
		DataRuns: []DataRun{{OffsetCluster: math.MaxInt64 / 2, LengthCluster: 1}},
	}
	_, err := RecoverFile(bytes.NewReader(nil), bs, df, io.Discard, DefaultMaxRecoverBytes)
	if err == nil {
		t.Fatal("expected cluster offset overflow")
	}
	if !strings.Contains(err.Error(), "overflow") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Test ExtractMFT with a fake volume
func TestExtractMFT(t *testing.T) {
	clusterSize := uint32(4096)
	mftCluster := uint64(100)
	mftOffset := int64(mftCluster) * int64(clusterSize)

	// Build a volume large enough to hold the MFT
	volumeSize := mftOffset + 10*int64(clusterSize)
	volumeData := make([]byte, volumeSize)

	// Write boot sector
	bootData := buildFakeBootSector(512, 8, mftCluster)
	copy(volumeData, bootData)

	// Build $MFT entry (entry 0) at the MFT offset
	// This entry needs a non-resident $DATA attribute with data runs describing the MFT itself
	mftEntry := make([]byte, 1024)
	copy(mftEntry[0:4], "FILE")
	binary.LittleEndian.PutUint16(mftEntry[0x04:], 0x30)      // fixup offset
	binary.LittleEndian.PutUint16(mftEntry[0x06:], 3)         // fixup count
	binary.LittleEndian.PutUint16(mftEntry[0x30:], 0x0000)    // fixup sig
	binary.LittleEndian.PutUint16(mftEntry[510:], 0x0000)     // sector end
	binary.LittleEndian.PutUint16(mftEntry[0x14:], 0x38)      // first attr offset
	binary.LittleEndian.PutUint16(mftEntry[0x16:], FlagInUse) // flags
	binary.LittleEndian.PutUint32(mftEntry[0x18:], 1024)      // used
	binary.LittleEndian.PutUint32(mftEntry[0x1C:], 1024)      // alloc

	// Build $DATA attr at offset 0x38 — non-resident, 3 clusters at mftCluster
	pos := 0x38
	mftDataSize := uint64(3 * clusterSize) // 3 clusters = 12KB
	binary.LittleEndian.PutUint32(mftEntry[pos:], AttrData)
	binary.LittleEndian.PutUint32(mftEntry[pos+4:], 0x48)           // attr length
	mftEntry[pos+8] = 1                                             // non-resident
	binary.LittleEndian.PutUint16(mftEntry[pos+0x20:], 0x40)        // data run offset
	binary.LittleEndian.PutUint64(mftEntry[pos+0x28:], mftDataSize) // alloc
	binary.LittleEndian.PutUint64(mftEntry[pos+0x30:], mftDataSize) // data size
	binary.LittleEndian.PutUint64(mftEntry[pos+0x38:], mftDataSize) // init size

	// Data run: 3 clusters at mftCluster (100)
	mftEntry[pos+0x40] = 0x21 // header
	mftEntry[pos+0x41] = 0x03 // length=3
	mftEntry[pos+0x42] = 0x64 // offset low byte = 100
	mftEntry[pos+0x43] = 0x00 // offset high byte
	mftEntry[pos+0x44] = 0x00 // terminator

	// End attr
	binary.LittleEndian.PutUint32(mftEntry[pos+0x48:], AttrEnd)

	// Write some identifiable data in the MFT area (clusters 2 and 3, beyond the first MFT record)
	for i := int64(1024); i < int64(mftDataSize); i++ {
		if mftOffset+i < int64(len(volumeData)) {
			volumeData[mftOffset+i] = byte(i % 251) // prime modulus for variety
		}
	}

	// Write MFT entry to volume at MFT offset (AFTER filling data, so it's not overwritten)
	copy(volumeData[mftOffset:], mftEntry)

	vol := io.ReadSeeker(bytes.NewReader(volumeData))
	bs, err := ParseBootSector(bytes.NewReader(volumeData))
	if err != nil {
		t.Fatalf("ParseBootSector failed: %v", err)
	}

	var out bytes.Buffer
	written, err := ExtractMFT(vol, bs, &out)
	if err != nil {
		t.Fatalf("ExtractMFT failed: %v", err)
	}

	if written != int64(mftDataSize) {
		t.Errorf("ExtractMFT wrote %d bytes, want %d", written, mftDataSize)
	}
}
