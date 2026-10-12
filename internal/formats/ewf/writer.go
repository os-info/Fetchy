package ewf

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
)

const maxEWFChunks = 100_000_000 // ~100M chunks

// Writer creates E01 format files
type Writer struct {
	basePath     string
	metadata     map[string]string
	chunkSize    int
	segmentSize  int64
	currentFile  *os.File
	currentSeg   int
	segWritten   int64
	totalWritten int64
	chunkOffsets []uint32 // offsets of chunks within current segment
	allChunks    int
}

// NewWriter creates a new E01 format writer.
func NewWriter(basePath string) (*Writer, error) {
	w := &Writer{
		basePath:    basePath,
		metadata:    make(map[string]string),
		chunkSize:   DefaultChunkSize,
		segmentSize: 2 * 1024 * 1024 * 1024, // 2GB segments
	}
	if err := w.openNextSegment(); err != nil {
		return nil, err
	}
	// Write file signature
	if _, err := w.currentFile.Write(Signature[:]); err != nil {
		return nil, err
	}
	w.segWritten = 8
	// Write header section with metadata
	if err := w.writeHeaderSection(); err != nil {
		return nil, err
	}
	return w, nil
}

func e01SegmentName(base string, num int) string {
	ext := filepath.Ext(base)
	name := strings.TrimSuffix(base, ext)
	if num == 1 {
		return name + ".E01"
	}
	return fmt.Sprintf("%s.E%02d", name, num)
}

func (w *Writer) openNextSegment() error {
	if w.currentFile != nil {
		w.currentFile.Close()
	}
	w.currentSeg++
	w.segWritten = 0
	w.chunkOffsets = nil
	path := filepath.Join(filepath.Dir(w.basePath), e01SegmentName(filepath.Base(w.basePath), w.currentSeg))
	// SECURITY: Forensic images contain sensitive data — restrict permissions (M8).
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	w.currentFile = f
	return nil
}

func (w *Writer) writeHeaderSection() error {
	// Build header content: key=value pairs, zlib compressed
	var buf bytes.Buffer
	buf.WriteString("1\nmain\n")
	for k, v := range w.metadata {
		buf.WriteString(fmt.Sprintf("%s\t%s\n", k, v))
	}
	buf.WriteString("\n")

	// Compress
	var compressed bytes.Buffer
	zw := zlib.NewWriter(&compressed)
	zw.Write(buf.Bytes())
	zw.Close()

	// Write section descriptor + compressed data
	desc := SectionDescriptor{}
	copy(desc.Type[:], "header")
	sectionSize := uint64(76 + compressed.Len())
	desc.Size = sectionSize
	desc.NextOffset = uint64(w.segWritten) + sectionSize

	descBytes := descToBytes(desc)
	// Calculate CRC of first 72 bytes
	crc := crc32.ChecksumIEEE(descBytes[:72])
	binary.LittleEndian.PutUint32(descBytes[72:76], crc)

	w.currentFile.Write(descBytes)
	w.currentFile.Write(compressed.Bytes())
	w.segWritten += int64(sectionSize)
	return nil
}

func (w *Writer) Write(p []byte) (int, error) {
	totalN := 0
	for len(p) > 0 {
		toWrite := w.chunkSize
		if toWrite > len(p) {
			toWrite = len(p)
		}

		chunk := p[:toWrite]

		// Compress chunk
		var compressed bytes.Buffer
		zw := zlib.NewWriter(&compressed)
		zw.Write(chunk)
		zw.Close()

		// Use compressed if smaller
		writeData := chunk
		if compressed.Len() < len(chunk) {
			writeData = compressed.Bytes()
		}

		// SECURITY: Bound chunk offset table size (M18 — MEDIUM).
		if len(w.chunkOffsets) >= maxEWFChunks {
			return totalN, fmt.Errorf("EWF chunk limit exceeded (%d); use larger chunk size or split output", maxEWFChunks)
		}
		// SECURITY: Detect uint32 overflow in chunk offset (M19 — MEDIUM).
		if w.segWritten > 0xFFFFFFFF {
			if err := w.openNextSegment(); err != nil {
				return totalN, err
			}
		}
		// Record chunk offset
		w.chunkOffsets = append(w.chunkOffsets, uint32(w.segWritten))

		// Write chunk data
		n, err := w.currentFile.Write(writeData)
		w.segWritten += int64(n)
		w.totalWritten += int64(toWrite)
		w.allChunks++
		totalN += toWrite
		p = p[toWrite:]

		if err != nil {
			return totalN, err
		}
	}
	return totalN, nil
}

// SetMetadata sets a metadata key-value pair for the E01 header.
func (w *Writer) SetMetadata(key, value string) {
	w.metadata[key] = value
}

// Finalize writes the done section and closes the file.
func (w *Writer) Finalize() error {
	// SECURITY: Guard against nil file (M20 — MEDIUM).
	if w.currentFile == nil {
		return nil
	}
	// Write done section
	desc := SectionDescriptor{}
	copy(desc.Type[:], "done")
	desc.Size = 76

	descBytes := descToBytes(desc)
	crc := crc32.ChecksumIEEE(descBytes[:72])
	binary.LittleEndian.PutUint32(descBytes[72:76], crc)
	w.currentFile.Write(descBytes)

	w.currentFile.Sync()
	return w.currentFile.Close()
}

// BytesWritten returns the total source data bytes written.
func (w *Writer) BytesWritten() int64 {
	return w.totalWritten
}

func descToBytes(d SectionDescriptor) []byte {
	buf := make([]byte, 76)
	copy(buf[0:16], d.Type[:])
	binary.LittleEndian.PutUint64(buf[16:24], d.NextOffset)
	binary.LittleEndian.PutUint64(buf[24:32], d.Size)
	copy(buf[32:72], d.Padding[:])
	binary.LittleEndian.PutUint32(buf[72:76], d.Checksum)
	return buf
}
