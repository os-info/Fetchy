package compress

import (
	"bytes"
	"compress/gzip"
	"math"
	"path/filepath"
	"strings"
)

// SampleSize is the number of bytes to sample for detection
const SampleSize = 4096

// IncompressibleExtensions contains file extensions that are already compressed
// or don't benefit from compression
var IncompressibleExtensions = []string{
	// Archives
	".zip", ".gz", ".bz2", ".xz", ".7z", ".rar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2",
	// Images
	".jpg", ".jpeg", ".png", ".gif", ".webp", ".avif", ".heic", ".heif",
	// Video
	".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".m4v",
	// Audio
	".mp3", ".aac", ".ogg", ".wma", ".flac", ".m4a", ".opus",
	// Documents (already compressed internally)
	".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp",
	// Other
	".zst", ".lz4", ".br",
}

// DetectCompressibility samples data and estimates compressibility.
// Returns a ratio where:
//   - 1.0 = no benefit (data is random or already compressed)
//   - <1.0 = data is compressible (lower is better)
//
// Uses entropy estimation for quick assessment.
func DetectCompressibility(data []byte) float64 {
	if len(data) == 0 {
		return 1.0
	}

	// Calculate Shannon entropy
	entropy := calculateEntropy(data)

	// Maximum entropy for 8-bit bytes is 8.0
	// Normalize to 0-1 range where 1 means maximum entropy (incompressible)
	return entropy / 8.0
}

// calculateEntropy calculates the Shannon entropy of the data
func calculateEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}

	// Count byte frequencies
	var freq [256]int
	for _, b := range data {
		freq[b]++
	}

	// Calculate entropy
	length := float64(len(data))
	var entropy float64
	for _, count := range freq {
		if count > 0 {
			p := float64(count) / length
			entropy -= p * math.Log2(p)
		}
	}

	return entropy
}

// IsCompressible returns true if data would benefit from compression.
// Uses trial compression to get an accurate assessment.
func IsCompressible(data []byte) bool {
	if len(data) == 0 {
		return false
	}

	// For small data, compression overhead might not be worth it
	if len(data) < 256 {
		return false
	}

	// Try actual compression to measure ratio
	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		// Fallback to entropy-based detection
		return DetectCompressibility(data) < 0.8
	}

	_, err = gw.Write(data)
	if err != nil {
		return DetectCompressibility(data) < 0.8
	}
	gw.Close()

	// Calculate compression ratio
	ratio := float64(buf.Len()) / float64(len(data))

	// Consider compressible if we get at least 20% reduction
	return ratio < 0.8
}

// hasIncompressibleExtension checks if filename has an incompressible extension
func hasIncompressibleExtension(filename string) bool {
	ext := strings.ToLower(filepath.Ext(filename))
	if ext == "" {
		return false
	}

	// Check for double extensions like .tar.gz
	base := strings.TrimSuffix(filename, ext)
	if base != filename {
		ext2 := strings.ToLower(filepath.Ext(base))
		if ext2 != "" {
			doubleExt := ext2 + ext
			for _, incomp := range IncompressibleExtensions {
				if doubleExt == incomp {
					return true
				}
			}
		}
	}

	for _, incomp := range IncompressibleExtensions {
		if ext == incomp {
			return true
		}
	}

	return false
}

// ShouldCompress checks filename and optionally samples content to determine
// if the file should be compressed.
// If sample is nil, only the filename extension is checked.
func ShouldCompress(filename string, sample []byte) bool {
	// First check extension
	if hasIncompressibleExtension(filename) {
		return false
	}

	// If no sample provided, default to compressing
	if sample == nil {
		return true
	}

	// Check if sample data is compressible
	return IsCompressible(sample)
}
