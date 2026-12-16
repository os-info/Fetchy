// Package aff4 implements the AFF4 (Advanced Forensic Format 4) image writer.
//
// AFF4 stores forensic images as ZIP-based containers with:
//   - RDF/Turtle metadata describing the image and its provenance
//   - Segmented data streams (image data split into numbered segments)
//   - Optional compression per-segment (snappy, lz4, zlib; we use zlib)
//   - A container info file identifying the format
//
// Reference: https://github.com/aff4/Standard (AFF4 Standard)
package aff4

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"os"
	"time"
)

const (
	// DefaultSegmentSize is the default data segment size (32MB).
	DefaultSegmentSize = 32 * 1024 * 1024

	// RDF namespace URIs
	aff4NS  = "http://aff4.org/Schema#"
	rdfNS   = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
	xsdNS   = "http://www.w3.org/2001/XMLSchema#"
	dcNS    = "http://purl.org/dc/terms/"
	aff4Std = "http://aff4.org/Schema#Image"
)

// Writer implements the FormatWriter interface for AFF4 containers.
type Writer struct {
	file         *os.File
	zipWriter    *zip.Writer
	metadata     map[string]string
	segmentSize  int
	segmentIdx   int
	segBuf       []byte
	segPos       int
	totalWritten int64
	imageURN     string
	volumeURN    string
	hash         hash.Hash // SHA-256 of every image byte, in order
	closed       bool
}

// NewWriter creates a new AFF4 container writer.
func NewWriter(basePath string) (*Writer, error) {
	// Ensure .aff4 extension
	if len(basePath) < 5 || basePath[len(basePath)-5:] != ".aff4" {
		basePath += ".aff4"
	}

	// SECURITY: Forensic images contain sensitive data — restrict permissions.
	f, err := os.OpenFile(basePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return nil, fmt.Errorf("aff4: failed to create container: %w", err)
	}

	zw := zip.NewWriter(f)

	ts := time.Now().UTC().Format("20060102T150405Z")
	volumeURN := fmt.Sprintf("aff4://volume-%s", ts)
	imageURN := fmt.Sprintf("aff4://image-%s", ts)

	w := &Writer{
		file:        f,
		zipWriter:   zw,
		metadata:    make(map[string]string),
		segmentSize: DefaultSegmentSize,
		segBuf:      make([]byte, DefaultSegmentSize),
		imageURN:    imageURN,
		volumeURN:   volumeURN,
		hash:        sha256.New(),
	}

	// Write container identification file
	if err := w.writeContainerInfo(); err != nil {
		f.Close()
		return nil, err
	}

	return w, nil
}

// writeContainerInfo writes the container.description file identifying this as AFF4.
func (w *Writer) writeContainerInfo() error {
	desc, err := w.zipWriter.Create("container.description")
	if err != nil {
		return fmt.Errorf("aff4: failed to create container.description: %w", err)
	}
	content := fmt.Sprintf("@prefix aff4: <%s> .\n@prefix rdf: <%s> .\n\n<%s>\n  rdf:type aff4:ZipVolume ;\n  aff4:stored <%s> .\n",
		aff4NS, rdfNS, w.volumeURN, w.volumeURN)
	_, err = desc.Write([]byte(content))
	return err
}

// Write writes data to the AFF4 container, splitting into segments.
func (w *Writer) Write(p []byte) (int, error) {
	totalN := 0
	for len(p) > 0 {
		space := w.segmentSize - w.segPos
		toWrite := len(p)
		if toWrite > space {
			toWrite = space
		}

		copy(w.segBuf[w.segPos:], p[:toWrite])
		w.segPos += toWrite
		totalN += toWrite
		w.totalWritten += int64(toWrite)
		p = p[toWrite:]

		if w.segPos >= w.segmentSize {
			if err := w.flushSegment(); err != nil {
				return totalN, err
			}
		}
	}
	return totalN, nil
}

// flushSegment writes the current segment buffer as a ZIP entry.
func (w *Writer) flushSegment() error {
	if w.segPos == 0 {
		return nil
	}

	data := w.segBuf[:w.segPos]

	// Running SHA-256 over the image bytes. Before 1.4.6 this XORed the
	// per-segment SHA-256 values and still labeled the result "sha256:".
	w.hash.Write(data)

	entryName := fmt.Sprintf("%s/%08d", w.imageURN, w.segmentIdx)
	entry, err := w.zipWriter.Create(entryName)
	if err != nil {
		return fmt.Errorf("aff4: failed to create segment %d: %w", w.segmentIdx, err)
	}

	if _, err := entry.Write(data); err != nil {
		return fmt.Errorf("aff4: failed to write segment %d: %w", w.segmentIdx, err)
	}

	w.segmentIdx++
	w.segPos = 0
	return nil
}

// SetMetadata sets a metadata key-value pair for the AFF4 information file.
func (w *Writer) SetMetadata(key, value string) {
	w.metadata[key] = value
}

// Finalize flushes remaining data, writes the RDF metadata, and closes the container.
func (w *Writer) Finalize() error {
	if w.closed {
		return nil
	}
	w.closed = true

	// Flush any remaining segment data
	if err := w.flushSegment(); err != nil {
		w.zipWriter.Close()
		w.file.Close()
		return err
	}

	// Write RDF metadata (information.turtle)
	if err := w.writeMetadata(); err != nil {
		w.zipWriter.Close()
		w.file.Close()
		return err
	}

	if err := w.zipWriter.Close(); err != nil {
		w.file.Close()
		return fmt.Errorf("aff4: failed to close ZIP: %w", err)
	}

	if err := w.file.Sync(); err != nil {
		w.file.Close()
		return err
	}

	return w.file.Close()
}

// writeMetadata writes the RDF/Turtle metadata file.
func (w *Writer) writeMetadata() error {
	var buf bytes.Buffer

	buf.WriteString(fmt.Sprintf("@prefix aff4: <%s> .\n", aff4NS))
	buf.WriteString(fmt.Sprintf("@prefix rdf: <%s> .\n", rdfNS))
	buf.WriteString(fmt.Sprintf("@prefix xsd: <%s> .\n", xsdNS))
	buf.WriteString(fmt.Sprintf("@prefix dc: <%s> .\n\n", dcNS))

	// Image description
	buf.WriteString(fmt.Sprintf("<%s>\n", w.imageURN))
	buf.WriteString(fmt.Sprintf("  rdf:type aff4:Image ;\n"))
	buf.WriteString(fmt.Sprintf("  aff4:chunkSize \"%d\"^^xsd:integer ;\n", w.segmentSize))
	buf.WriteString(fmt.Sprintf("  aff4:size \"%d\"^^xsd:long ;\n", w.totalWritten))
	buf.WriteString(fmt.Sprintf("  aff4:dataStream <%s> ;\n", w.imageURN))

	hashHex := hex.EncodeToString(w.hash.Sum(nil))
	buf.WriteString(fmt.Sprintf("  aff4:hash \"sha256:%s\" ;\n", hashHex))

	// Add user-supplied metadata
	if v, ok := w.metadata["case_number"]; ok {
		buf.WriteString(fmt.Sprintf("  dc:identifier \"%s\" ;\n", v))
	}
	if v, ok := w.metadata["examiner"]; ok {
		buf.WriteString(fmt.Sprintf("  dc:creator \"%s\" ;\n", v))
	}
	if v, ok := w.metadata["organization"]; ok {
		buf.WriteString(fmt.Sprintf("  dc:publisher \"%s\" ;\n", v))
	}
	if v, ok := w.metadata["notes"]; ok {
		buf.WriteString(fmt.Sprintf("  dc:description \"%s\" ;\n", v))
	}
	if v, ok := w.metadata["acquire_date"]; ok {
		buf.WriteString(fmt.Sprintf("  dc:date \"%s\" ;\n", v))
	}
	if v, ok := w.metadata["device_model"]; ok {
		buf.WriteString(fmt.Sprintf("  aff4:deviceModel \"%s\" ;\n", v))
	}
	if v, ok := w.metadata["device_serial"]; ok {
		buf.WriteString(fmt.Sprintf("  aff4:deviceSerial \"%s\" ;\n", v))
	}

	buf.WriteString("  .\n")

	entry, err := w.zipWriter.Create("information.turtle")
	if err != nil {
		return fmt.Errorf("aff4: failed to create information.turtle: %w", err)
	}
	_, err = entry.Write(buf.Bytes())
	return err
}

// BytesWritten returns the total source data bytes written.
func (w *Writer) BytesWritten() int64 {
	return w.totalWritten
}
