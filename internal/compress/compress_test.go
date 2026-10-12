package compress

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"
)

func TestTypeString(t *testing.T) {
	tests := []struct {
		typ  Type
		want string
	}{
		{None, "none"},
		{Gzip, "gzip"},
		{LZ4, "lz4"},
		{Type(99), "unknown(99)"},
	}

	for _, tt := range tests {
		got := tt.typ.String()
		if got != tt.want {
			t.Errorf("Type(%d).String() = %q, want %q", tt.typ, got, tt.want)
		}
	}
}

func TestParseType(t *testing.T) {
	tests := []struct {
		input   string
		want    Type
		wantErr bool
	}{
		{"none", None, false},
		{"", None, false},
		{"gzip", Gzip, false},
		{"auto", None, false},
		{"lz4", LZ4, false},
		{"invalid", None, true},
	}

	for _, tt := range tests {
		got, err := ParseType(tt.input)
		if (err != nil) != tt.wantErr {
			t.Errorf("ParseType(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			continue
		}
		if !tt.wantErr && got != tt.want {
			t.Errorf("ParseType(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

func TestGzipCompressorRoundtrip(t *testing.T) {
	testData := []byte("Hello, World! This is a test of gzip compression. " +
		"Adding more text to make compression worthwhile. " +
		strings.Repeat("repeated text ", 100))

	compressor := NewGzipCompressor(gzip.DefaultCompression)

	// Test Type()
	if compressor.Type() != Gzip {
		t.Errorf("GzipCompressor.Type() = %v, want %v", compressor.Type(), Gzip)
	}

	// Compress
	var compressed bytes.Buffer
	writer, err := compressor.Compress(&compressed)
	if err != nil {
		t.Fatalf("Compress() error = %v", err)
	}
	_, err = writer.Write(testData)
	if err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	err = writer.Close()
	if err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	// Verify compression actually reduced size
	if compressed.Len() >= len(testData) {
		t.Errorf("Compression did not reduce size: %d >= %d", compressed.Len(), len(testData))
	}

	// Decompress
	reader, err := compressor.Decompress(&compressed)
	if err != nil {
		t.Fatalf("Decompress() error = %v", err)
	}
	decompressed, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	err = reader.Close()
	if err != nil {
		t.Fatalf("Reader Close() error = %v", err)
	}

	// Verify roundtrip
	if !bytes.Equal(testData, decompressed) {
		t.Errorf("Roundtrip failed: got %d bytes, want %d bytes", len(decompressed), len(testData))
	}
}

func TestLZ4CompressorRoundtrip(t *testing.T) {
	testData := []byte("Hello, World! This is a test of LZ4 compression. " +
		"Adding more text to make compression worthwhile. " +
		strings.Repeat("repeated text ", 100))

	compressor := &LZ4Compressor{}

	// Test Type()
	if compressor.Type() != LZ4 {
		t.Errorf("LZ4Compressor.Type() = %v, want %v", compressor.Type(), LZ4)
	}

	// Compress
	var compressed bytes.Buffer
	writer, err := compressor.Compress(&compressed)
	if err != nil {
		t.Fatalf("Compress() error = %v", err)
	}
	_, err = writer.Write(testData)
	if err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	err = writer.Close()
	if err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	// Verify compression actually reduced size
	if compressed.Len() >= len(testData) {
		t.Errorf("Compression did not reduce size: %d >= %d", compressed.Len(), len(testData))
	}

	// Decompress
	reader, err := compressor.Decompress(&compressed)
	if err != nil {
		t.Fatalf("Decompress() error = %v", err)
	}
	decompressed, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	err = reader.Close()
	if err != nil {
		t.Fatalf("Reader Close() error = %v", err)
	}

	// Verify roundtrip
	if !bytes.Equal(testData, decompressed) {
		t.Errorf("Roundtrip failed: got %d bytes, want %d bytes", len(decompressed), len(testData))
	}
}

func TestGzipCompressorLevels(t *testing.T) {
	testData := []byte(strings.Repeat("compressible data ", 1000))

	levels := []int{gzip.BestSpeed, gzip.DefaultCompression, gzip.BestCompression}

	for _, level := range levels {
		compressor := NewGzipCompressor(level)

		var buf bytes.Buffer
		writer, err := compressor.Compress(&buf)
		if err != nil {
			t.Fatalf("Compress(level=%d) error = %v", level, err)
		}
		writer.Write(testData)
		writer.Close()

		t.Logf("Level %d: %d -> %d bytes (%.1f%%)", level, len(testData), buf.Len(),
			float64(buf.Len())/float64(len(testData))*100)
	}
}

func TestNoCompressorPassthrough(t *testing.T) {
	testData := []byte("Hello, World!")

	compressor := &NoCompressor{}

	// Test Type()
	if compressor.Type() != None {
		t.Errorf("NoCompressor.Type() = %v, want %v", compressor.Type(), None)
	}

	// Compress (should be passthrough)
	var buf bytes.Buffer
	writer, err := compressor.Compress(&buf)
	if err != nil {
		t.Fatalf("Compress() error = %v", err)
	}
	_, err = writer.Write(testData)
	if err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	err = writer.Close()
	if err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if !bytes.Equal(buf.Bytes(), testData) {
		t.Errorf("NoCompressor.Compress() modified data")
	}

	// Decompress (should be passthrough)
	reader, err := compressor.Decompress(&buf)
	if err != nil {
		t.Fatalf("Decompress() error = %v", err)
	}
	decompressed, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	err = reader.Close()
	if err != nil {
		t.Fatalf("Reader Close() error = %v", err)
	}

	if !bytes.Equal(decompressed, testData) {
		t.Errorf("NoCompressor.Decompress() modified data")
	}
}

func TestNewCompressor(t *testing.T) {
	tests := []struct {
		typ      Type
		wantType Type
	}{
		{None, None},
		{Gzip, Gzip},
		{LZ4, LZ4},
		{Type(99), None}, // Unknown falls back to None
	}

	for _, tt := range tests {
		c := NewCompressor(tt.typ)
		if c.Type() != tt.wantType {
			t.Errorf("NewCompressor(%v).Type() = %v, want %v", tt.typ, c.Type(), tt.wantType)
		}
	}
}

func TestDetectCompressibility(t *testing.T) {
	tests := []struct {
		name         string
		data         []byte
		wantLowRatio bool // true if we expect ratio < 0.9
	}{
		{
			name:         "empty data",
			data:         []byte{},
			wantLowRatio: false,
		},
		{
			name:         "highly compressible (repeated)",
			data:         bytes.Repeat([]byte("a"), 1000),
			wantLowRatio: true,
		},
		{
			name:         "compressible text",
			data:         []byte(strings.Repeat("hello world ", 100)),
			wantLowRatio: true,
		},
		{
			name:         "random-like data",
			data:         randomBytes(1000),
			wantLowRatio: false,
		},
	}

	for _, tt := range tests {
		ratio := DetectCompressibility(tt.data)
		isLow := ratio < 0.9
		if isLow != tt.wantLowRatio {
			t.Errorf("DetectCompressibility(%s) = %.3f, wantLowRatio = %v, gotLowRatio = %v",
				tt.name, ratio, tt.wantLowRatio, isLow)
		}
	}
}

func TestIsCompressible(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{
			name: "empty",
			data: []byte{},
			want: false,
		},
		{
			name: "too small",
			data: []byte("hi"),
			want: false,
		},
		{
			name: "compressible text",
			data: []byte(strings.Repeat("hello world ", 100)),
			want: true,
		},
		{
			name: "random data",
			data: randomBytes(1000),
			want: false,
		},
	}

	for _, tt := range tests {
		got := IsCompressible(tt.data)
		if got != tt.want {
			t.Errorf("IsCompressible(%s) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestIncompressibleExtensions(t *testing.T) {
	incompressible := []string{
		"file.zip", "file.gz", "file.jpg", "file.mp4", "file.pdf",
		"archive.tar.gz", "archive.tar.bz2",
		"FILE.ZIP", "Image.JPEG", // test case insensitivity
	}

	for _, filename := range incompressible {
		if !hasIncompressibleExtension(filename) {
			t.Errorf("hasIncompressibleExtension(%q) = false, want true", filename)
		}
	}

	compressible := []string{
		"file.txt", "file.log", "file.json", "file.xml",
		"script.py", "code.go", "data.csv",
		"noextension",
	}

	for _, filename := range compressible {
		if hasIncompressibleExtension(filename) {
			t.Errorf("hasIncompressibleExtension(%q) = true, want false", filename)
		}
	}
}

func TestShouldCompress(t *testing.T) {
	tests := []struct {
		name     string
		filename string
		sample   []byte
		want     bool
	}{
		{
			name:     "jpeg file",
			filename: "photo.jpg",
			sample:   nil,
			want:     false,
		},
		{
			name:     "text file without sample",
			filename: "readme.txt",
			sample:   nil,
			want:     true,
		},
		{
			name:     "text file with compressible sample",
			filename: "data.txt",
			sample:   []byte(strings.Repeat("compressible text ", 100)),
			want:     true,
		},
		{
			name:     "text file with random sample",
			filename: "random.bin",
			sample:   randomBytes(1000),
			want:     false,
		},
		{
			name:     "tar.gz file",
			filename: "archive.tar.gz",
			sample:   nil,
			want:     false,
		},
	}

	for _, tt := range tests {
		got := ShouldCompress(tt.filename, tt.sample)
		if got != tt.want {
			t.Errorf("ShouldCompress(%q, sample) = %v, want %v", tt.filename, got, tt.want)
		}
	}
}

// randomBytes generates pseudo-random bytes for testing
func randomBytes(n int) []byte {
	b := make([]byte, n)
	// Use a simple LCG for reproducible "random" data
	x := uint32(12345)
	for i := 0; i < n; i++ {
		x = x*1103515245 + 12345
		b[i] = byte(x >> 16)
	}
	return b
}

func BenchmarkGzipCompress(b *testing.B) {
	data := []byte(strings.Repeat("benchmark compression test data ", 1000))
	compressor := NewGzipCompressor(gzip.DefaultCompression)

	b.ResetTimer()
	b.SetBytes(int64(len(data)))

	for i := 0; i < b.N; i++ {
		var buf bytes.Buffer
		w, _ := compressor.Compress(&buf)
		w.Write(data)
		w.Close()
	}
}

func BenchmarkDetectCompressibility(b *testing.B) {
	data := []byte(strings.Repeat("benchmark data for entropy calculation ", 100))

	b.ResetTimer()
	b.SetBytes(int64(len(data)))

	for i := 0; i < b.N; i++ {
		DetectCompressibility(data)
	}
}
