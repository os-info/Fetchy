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
	// Sizer, if set, reads the file's own header (reader at the hit) and
	// returns its exact size. A hit it cannot size is listed, not carved.
	Sizer func(io.ReadSeeker) (int64, error)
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
			Sizer:     PSTSize,
		},
		{
			Name:      "OST",
			Extension: ".ost",
			Header:    []byte("!BDN"), // Same magic as PST
			MaxSize:   50 * 1024 * 1024 * 1024,
			MinSize:   32 * 1024,
			Sizer:     PSTSize,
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
			Footer:    []byte("IEND\xAE\x42\x60\x82"), // IEND chunk type + its fixed CRC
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

	// Signatures are checked at every 512-byte sector start. span is how far
	// past a sector start we must be able to see to test every header.
	span := 0
	for _, sig := range s.cfg.Signatures {
		if n := int(sig.HeaderOff) + len(sig.Header); n > span {
			span = n
		}
	}
	bufSize := s.cfg.BufferSize
	if bufSize < 2*sectorSize+span {
		bufSize = 2*sectorSize + span
	}
	buf := make([]byte, bufSize)

	startPos := s.cfg.ScanStart
	if _, err := s.reader.Seek(startPos, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek to start failed: %w", err)
	}

	// buf[0:filled] holds bytes from absolute offset bufStart. next is the
	// next sector start to test. Before 1.4.6 a 3-byte overlap was copied to
	// the buffer head and the 512-byte stride was taken from there, so after
	// the first 4 MiB every tested offset was 3 bytes off a sector boundary
	// and no later file was found.
	bufStart := startPos
	filled := 0
	next := (startPos + sectorSize - 1) / sectorSize * sectorSize
	for {
		n, err := io.ReadFull(s.reader, buf[filled:])
		filled += n
		eof := err == io.EOF || err == io.ErrUnexpectedEOF
		if err != nil && !eof {
			return s.hits, fmt.Errorf("read error at offset %d: %w", bufStart+int64(filled), err)
		}
		limit := bufStart + int64(filled)
		if s.cfg.ScanEnd > 0 && s.cfg.ScanEnd < limit {
			limit = s.cfg.ScanEnd
			eof = true
		}
		for ; next < limit; next += sectorSize {
			pos := int(next - bufStart)
			if pos+span > filled && !eof {
				break // need more data to test this sector
			}
			for sigIdx := range s.cfg.Signatures {
				sig := &s.cfg.Signatures[sigIdx]
				checkPos := pos + int(sig.HeaderOff)
				if checkPos+len(sig.Header) > filled || !matchBytes(buf[checkPos:], sig.Header) {
					continue
				}
				s.addHit(next, sig)
				if s.cfg.MaxHits > 0 && len(s.hits) >= s.cfg.MaxHits {
					return s.hits, nil
				}
			}
		}
		if eof {
			break
		}
		keep := int(next - bufStart)
		if keep > filled {
			keep = filled
		}
		copy(buf, buf[keep:filled])
		filled -= keep
		bufStart += int64(keep)
	}
	return s.hits, nil
}

const sectorSize = 512

// addHit sizes and optionally carves one header match. The reader position
// is restored so scanning continues where it was.
func (s *Scanner) addHit(off int64, sig *Signature) {
	hit := Hit{Signature: sig, DiskOffset: off, Size: sig.MaxSize}
	if sig.Footer != nil {
		if n := s.searchFooter(off, sig); n > 0 {
			hit.Size = n
		}
	}
	if sig.Sizer != nil {
		hit.Size = 0
		saved, _ := s.reader.Seek(0, io.SeekCurrent)
		if _, err := s.reader.Seek(off, io.SeekStart); err == nil {
			if n, err := sig.Sizer(s.reader); err == nil && n >= sig.MinSize && n <= sig.MaxSize {
				hit.Size = n
			}
		}
		s.reader.Seek(saved, io.SeekStart)
	}
	// A sized signature whose header gives no usable size is reported but
	// not carved; carving MaxSize (50 GB for PST) from every "!BDN" would
	// copy the rest of the volume each time.
	if s.cfg.CarveFiles && s.cfg.OutputDir != "" && hit.Size > 0 {
		if outPath := s.carveFile(hit); outPath != "" {
			hit.Recovered = true
			hit.OutputPath = outPath
		}
	}
	s.hits = append(s.hits, hit)
	if s.cfg.OnHit != nil {
		s.cfg.OnHit(hit)
	}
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

	if wVer == 14 || wVer == 15 {
		// ANSI PST: ROOT.ibFileEof at offset 168 (4 bytes, little-endian)
		size := int64(header[168]) | int64(header[169])<<8 | int64(header[170])<<16 | int64(header[171])<<24
		if size > 0 {
			return size, nil
		}
	}
	return 0, fmt.Errorf("cannot determine PST size from header (version %d)", wVer)
}
