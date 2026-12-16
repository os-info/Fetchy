package cli

import (
	"testing"

	"github.com/os-info/Fetchy/internal/compress"
)

func TestParseRate(t *testing.T) {
	ok := map[string]int64{"16KB": 16 << 10, "10MB": 10 << 20, "10mb/s": 10 << 20, " 1.5MB/S ": 3 << 19, "1G": 1 << 30}
	for in, want := range ok {
		got, err := parseRate(in)
		if err != nil || got != want {
			t.Errorf("parseRate(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0", "15KB", "fast", "10 MB/h"} {
		if _, err := parseRate(in); err == nil {
			t.Errorf("parseRate(%q) accepted", in)
		}
	}
}

func TestParseCompressionOptIn(t *testing.T) {
	if f := sendCmd.Flags().Lookup("compress"); f == nil || f.DefValue != "none" {
		t.Fatalf("--compress default must be none, got %+v", f)
	}
	if f := sendCmd.Flags().Lookup("skip-zero"); f == nil || f.DefValue != "false" {
		t.Fatalf("--skip-zero default must be false, got %+v", f)
	}
	for in, want := range map[string]compress.Type{
		"none": compress.None, "": compress.None, "off": compress.None,
		"lz4": compress.LZ4, "auto": compress.LZ4, "on": compress.LZ4, "gzip": compress.LZ4, "LZ4": compress.LZ4,
	} {
		got, err := parseCompression(in)
		if err != nil || got != want {
			t.Errorf("parseCompression(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := parseCompression("zstd"); err == nil {
		t.Error("zstd accepted")
	}
}
