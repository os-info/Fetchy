// Package carve implements file signature-based carving from raw disk data.
// It scans for known file headers and optionally footers to extract files
// from unallocated space or raw disk images.
package carve

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Signature defines a known file type signature for carving.
type Signature struct {
	Name      string // e.g. "PST", "EVTX", "PDF"
	Extension string // e.g. ".pst", ".evtx", ".pdf"
	Header    []byte // Magic bytes at start of file
	HeaderOff int64  // Offset from start where header appears (usually 0)
	Footer    []byte // Optional: magic bytes at end of file (nil = no footer)
	MaxSize   int64  // Maximum expected file size (for carving without footer)
	MinSize   int64  // Minimum expected file size
}

// Hit records a carved file found during scanning.
type Hit struct {
	Signature  *Signature
	DiskOffset int64  // Byte offset on disk where the file starts
	Size       int64  // Estimated or exact size
	Recovered  bool   // True if successfully carved to disk
	OutputPath string // Where the carved file was written
}

// BuiltinSignatures returns the default set of file signatures for carving.
func BuiltinSignatures() []Signature {
	return []Signature{
		{
			Name:      "PST",
			Extension: ".pst",
			Header:    []byte("!BDN"),          // PST magic: 21 42 44 4E
			MaxSize:   50 * 1024 * 1024 * 1024, // 50 GB
			MinSize:   32 * 1024,               // 32 KB minimum
		},
		{
			Name:      "OST",
			Extension: ".ost",
			Header:    []byte("!BDN"), // Same magic as PST
			MaxSize:   50 * 1024 * 1024 * 1024,
			MinSize:   32 * 1024,
		},
		{
			Name:      "EVTX",
			Extension: ".evtx",
			Header:    []byte("ElfFile\x00"),
			MaxSize:   1024 * 1024 * 1024, // 1 GB
			MinSize:   4096,
		},
		{
			Name:      "PDF",
			Extension: ".pdf",
			Header:    []byte("%PDF"),
			Footer:    []byte("%%EOF"),
			MaxSize:   2 * 1024 * 1024 * 1024, // 2 GB
			MinSize:   67,                     // Minimal PDF
		},
		{
			Name:      "ZIP",
			Extension: ".zip",
			Header:    []byte("PK\x03\x04"),
			MaxSize:   10 * 1024 * 1024 * 1024, // 10 GB
			MinSize:   22,
		},
		{
			Name:      "DOCX",
			Extension: ".docx",
			Header:    []byte("PK\x03\x04"), // OOXML = ZIP
			MaxSize:   1024 * 1024 * 1024,
			MinSize:   22,
		},
		{
			Name:      "SQLITE",
			Extension: ".db",
			Header:    []byte("SQLite format 3\x00"),
			MaxSize:   10 * 1024 * 1024 * 1024,
			MinSize:   512,
		},
		{
			Name:      "REG",
			Extension: ".reg",
			Header:    []byte("regf"),
			MaxSize:   2 * 1024 * 1024 * 1024,
			MinSize:   4096,
		},
		{
			Name:      "JPEG",
			Extension: ".jpg",
			Header:    []byte{0xFF, 0xD8, 0xFF},
			Footer:    []byte{0xFF, 0xD9},
			MaxSize:   100 * 1024 * 1024, // 100 MB
			MinSize:   107,
		},
		{
			Name:      "PNG",
			Extension: ".png",
			Header:    []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A},
			Footer:    []byte("IEND"),
			MaxSize:   100 * 1024 * 1024,
			MinSize:   67,
		},
		{
			Name:      "LNK",
			Extension: ".lnk",
			Header:    []byte{0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00},
			MaxSize:   1024 * 1024, // 1 MB
			MinSize:   76,
		},
		{
			Name:      "PREFETCH",
			Extension: ".pf",
			Header:    mustDecodeHex("11000000534341"), // SCAM header variant
			MaxSize:   10 * 1024 * 1024,
			MinSize:   1024,
		},
	}
}

func mustDecodeHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// SignaturesByExtension returns only the signatures matching the given extensions.
func SignaturesByExtension(all []Signature, exts []string) []Signature {
	extMap := make(map[string]bool)
	for _, e := range exts {
		e = strings.ToLower(e)
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		extMap[e] = true
	}

	var matched []Signature
	for _, sig := range all {
		if extMap[strings.ToLower(sig.Extension)] {
			matched = append(matched, sig)
		}
	}
	return matched
}

// Config controls the carving process.
type Config struct {
	Signatures []Signature
	OutputDir  string
	MaxHits    int           // Stop after this many hits (0 = unlimited)
	ScanStart  int64         // Start scanning at this byte offset
	ScanEnd    int64         // Stop scanning at this byte offset (0 = end of reader)
	BufferSize int           // Read buffer size (default 4MB)
	OnHit      func(hit Hit) // Callback for each hit found
	CarveFiles bool          // Actually carve files to OutputDir (vs scan-only)
}

// Scanner scans a reader for file signatures.
type Scanner struct {
	cfg    Config
	reader io.ReadSeeker
	hits   []Hit
}

// NewScanner creates a carving scanner.
func NewScanner(reader io.ReadSeeker, cfg Config) *Scanner {
	if cfg.BufferSize == 0 {
		cfg.BufferSize = 4 * 1024 * 1024
	}
	return &Scanner{
		cfg:    cfg,
		reader: reader,
	}
}

// Scan searches for file signatures in the reader.
// Returns all hits found.
func (s *Scanner) Scan() ([]Hit, error) {
	if len(s.cfg.Signatures) == 0 {
		return nil, fmt.Errorf("no signatures configured")
	}

	// Find the longest header for overlap management
	maxHeaderLen := 0
	for _, sig := range s.cfg.Signatures {
		if len(sig.Header) > maxHeaderLen {
			maxHeaderLen = len(sig.Header)
		}
	}

	bufSize := s.cfg.BufferSize
	buf := make([]byte, bufSize+maxHeaderLen) // Extra for overlap
	overlap := maxHeaderLen - 1
	if overlap < 0 {
		overlap = 0
	}

	// Seek to start position
	startPos := s.cfg.ScanStart
	if _, err := s.reader.Seek(startPos, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek to start failed: %w", err)
	}

	// Sector-aligned scanning
	diskOffset := startPos
	var prevTail []byte

	for {
		if s.cfg.MaxHits > 0 && len(s.hits) >= s.cfg.MaxHits {
			break
		}
		if s.cfg.ScanEnd > 0 && diskOffset >= s.cfg.ScanEnd {
			break
		}

		// Copy overlap from previous read
		readStart := 0
		if len(prevTail) > 0 {
			copy(buf, prevTail)
			readStart = len(prevTail)
		}

		n, err := s.reader.Read(buf[readStart:bufSize])
		if n == 0 {
			if err == io.EOF {
				break
			}
			if err != nil {
				return s.hits, fmt.Errorf("read error at offset %d: %w", diskOffset, err)
			}
		}

		totalBytes := readStart + n

		// Scan the buffer for signatures (sector-aligned: every 512 bytes)
		for pos := 0; pos < totalBytes; pos += 512 {
			for sigIdx := range s.cfg.Signatures {
				sig := &s.cfg.Signatures[sigIdx]
				checkPos := pos + int(sig.HeaderOff)
				if checkPos+len(sig.Header) > totalBytes {
					continue
				}

				if matchBytes(buf[checkPos:], sig.Header) {
					absOffset := diskOffset - int64(readStart) + int64(pos)
					hit := Hit{
						Signature:  sig,
						DiskOffset: absOffset,
						Size:       sig.MaxSize, // Initial estimate
					}

					// Try to determine actual size
					if sig.Footer != nil {
						// Search for footer
						actualSize := s.searchFooter(absOffset, sig)
						if actualSize > 0 {
							hit.Size = actualSize
						}
					}

					// Carve if configured
					if s.cfg.CarveFiles && s.cfg.OutputDir != "" {
						outPath := s.carveFile(hit)
						if outPath != "" {
							hit.Recovered = true
							hit.OutputPath = outPath
						}
					}

					s.hits = append(s.hits, hit)
					if s.cfg.OnHit != nil {
						s.cfg.OnHit(hit)
					}
				}
			}
		}

		// Save overlap for next iteration
		if totalBytes > overlap {
			prevTail = make([]byte, overlap)
			copy(prevTail, buf[totalBytes-overlap:totalBytes])
		}

		diskOffset += int64(n)
	}

	return s.hits, nil
}

// searchFooter searches forward from a hit offset for the file's footer signature.
func (s *Scanner) searchFooter(startOffset int64, sig *Signature) int64 {
	if sig.Footer == nil {
		return 0
	}

	// Save current position
	saved, _ := s.reader.Seek(0, io.SeekCurrent)
	defer s.reader.Seek(saved, io.SeekStart)

	if _, err := s.reader.Seek(startOffset, io.SeekStart); err != nil {
		return 0
	}

	buf := make([]byte, 65536)
	var scanned int64

	for scanned < sig.MaxSize {
		n, err := s.reader.Read(buf)
		if n == 0 {
			break
		}

		// Search for footer in this chunk
		for i := 0; i <= n-len(sig.Footer); i++ {
			if matchBytes(buf[i:], sig.Footer) {
				return scanned + int64(i) + int64(len(sig.Footer))
			}
		}

		scanned += int64(n)
		if err != nil {
			break
		}
	}

	return 0 // Footer not found
}

// carveFile extracts the file data and writes it to the output directory.
func (s *Scanner) carveFile(hit Hit) string {
	// Save current position
	saved, _ := s.reader.Seek(0, io.SeekCurrent)
	defer s.reader.Seek(saved, io.SeekStart)

	if _, err := s.reader.Seek(hit.DiskOffset, io.SeekStart); err != nil {
		return ""
	}

	filename := fmt.Sprintf("carved_%s_offset_%d%s",
		hit.Signature.Name, hit.DiskOffset, hit.Signature.Extension)
	outPath := filepath.Join(s.cfg.OutputDir, filename)

	f, err := createPrivateFile(outPath)
	if err != nil {
		return ""
	}
	defer f.Close()

	remaining := hit.Size
	if remaining <= 0 || remaining > hit.Signature.MaxSize {
		remaining = hit.Signature.MaxSize
	}

	buf := make([]byte, 1024*1024) // 1MB chunks
	for remaining > 0 {
		readSize := int64(len(buf))
		if readSize > remaining {
			readSize = remaining
		}
		n, err := s.reader.Read(buf[:readSize])
		if n > 0 {
			f.Write(buf[:n])
			remaining -= int64(n)
		}
		if err != nil {
			break
		}
	}

	return outPath
}

func createPrivateFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
}

// matchBytes checks if data starts with pattern.
func matchBytes(data, pattern []byte) bool {
	if len(data) < len(pattern) {
		return false
	}
	for i, b := range pattern {
		if data[i] != b {
			return false
		}
	}
	return true
}

// PSTSize reads the PST file header to determine the actual file size.
// PST files store their size in the header at specific offsets.
// reader should be positioned at the start of the PST.
func PSTSize(reader io.ReadSeeker) (int64, error) {
	// PST header starts with "!BDN" (21 42 44 4E)
	header := make([]byte, 564) // Enough for ANSI and Unicode PST headers
	if _, err := io.ReadFull(reader, header); err != nil {
		return 0, fmt.Errorf("failed to read PST header: %w", err)
	}

	if string(header[0:4]) != "!BDN" {
		return 0, fmt.Errorf("not a PST file")
	}

	// Check PST version at offset 10
	// wVer: 14-15 = ANSI PST, 23+ = Unicode PST
	wVer := uint16(header[10]) | uint16(header[11])<<8

	if wVer >= 23 {
		// Unicode PST: file size at offset 184 (8 bytes, little-endian)
		if len(header) >= 192 {
			size := int64(header[184]) | int64(header[185])<<8 |
				int64(header[186])<<16 | int64(header[187])<<24 |
				int64(header[188])<<32 | int64(header[189])<<40 |
				int64(header[190])<<48 | int64(header[191])<<56
			if size > 0 {
				return size, nil
			}
		}
	}

	// ANSI PST or fallback: can't reliably determine size from header
	return 0, fmt.Errorf("cannot determine PST size from header (version %d)", wVer)
}
