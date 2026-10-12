// Package recover provides forensic file recovery capabilities:
// NTFS MFT extraction, deleted file recovery, file carving, and
// targeted sector-range reading from raw disks.
package recover

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

// SectorRange defines a contiguous range of bytes to read from a disk.
type SectorRange struct {
	Offset int64 // Start byte offset
	Length int64 // Number of bytes to read
}

// ParseSectorRanges parses a comma-separated list of "offset:length" pairs.
// Both offset and length can use suffixes: K, M, G, T (powers of 1024).
// Example: "0:1M,1048576:4096,2G:512M"
func ParseSectorRanges(spec string) ([]SectorRange, error) {
	if spec == "" {
		return nil, fmt.Errorf("empty sector range specification")
	}

	parts := strings.Split(spec, ",")
	var ranges []SectorRange

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		colonIdx := strings.Index(part, ":")
		if colonIdx < 0 {
			return nil, fmt.Errorf("invalid sector range %q: expected offset:length", part)
		}

		offset, err := parseSize(part[:colonIdx])
		if err != nil {
			return nil, fmt.Errorf("invalid offset in %q: %w", part, err)
		}

		length, err := parseSize(part[colonIdx+1:])
		if err != nil {
			return nil, fmt.Errorf("invalid length in %q: %w", part, err)
		}

		if offset < 0 {
			return nil, fmt.Errorf("negative offset in %q", part)
		}
		if length <= 0 {
			return nil, fmt.Errorf("non-positive length in %q", part)
		}

		ranges = append(ranges, SectorRange{Offset: offset, Length: length})
	}

	if len(ranges) == 0 {
		return nil, fmt.Errorf("no valid sector ranges found")
	}

	return ranges, nil
}

// ReadSectorRanges reads the specified byte ranges from src and writes them to dst.
// Returns total bytes written.
func ReadSectorRanges(src io.ReadSeeker, dst io.Writer, ranges []SectorRange) (int64, error) {
	var total int64
	buf := make([]byte, 1024*1024) // 1MB buffer

	for i, r := range ranges {
		if _, err := src.Seek(r.Offset, io.SeekStart); err != nil {
			return total, fmt.Errorf("range %d: seek to offset %d failed: %w", i, r.Offset, err)
		}

		remaining := r.Length
		for remaining > 0 {
			readSize := int64(len(buf))
			if readSize > remaining {
				readSize = remaining
			}
			n, err := src.Read(buf[:readSize])
			if n > 0 {
				wn, werr := dst.Write(buf[:n])
				if werr != nil {
					return total, fmt.Errorf("range %d: write error: %w", i, werr)
				}
				total += int64(wn)
				remaining -= int64(n)
			}
			if err != nil {
				if err == io.EOF {
					break
				}
				return total, fmt.Errorf("range %d: read error at offset %d: %w", i, r.Offset+r.Length-remaining, err)
			}
		}
	}

	return total, nil
}

// DataRunsToRanges converts NTFS data runs to sector ranges.
func DataRunsToRanges(clusterSize uint32, runs []DataRunInfo) []SectorRange {
	var ranges []SectorRange
	for _, run := range runs {
		if run.Sparse {
			continue
		}
		ranges = append(ranges, SectorRange{
			Offset: run.OffsetCluster * int64(clusterSize),
			Length: run.LengthCluster * int64(clusterSize),
		})
	}
	return ranges
}

// DataRunInfo mirrors ntfs.DataRun for use without importing the ntfs package directly.
type DataRunInfo struct {
	OffsetCluster int64
	LengthCluster int64
	Sparse        bool
}

// parseSize parses a size string with optional suffix (K, M, G, T).
func parseSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty size")
	}

	multiplier := int64(1)
	last := s[len(s)-1]
	switch last {
	case 'K', 'k':
		multiplier = 1024
		s = s[:len(s)-1]
	case 'M', 'm':
		multiplier = 1024 * 1024
		s = s[:len(s)-1]
	case 'G', 'g':
		multiplier = 1024 * 1024 * 1024
		s = s[:len(s)-1]
	case 'T', 't':
		multiplier = 1024 * 1024 * 1024 * 1024
		s = s[:len(s)-1]
	}

	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0, err
	}

	return n * multiplier, nil
}
