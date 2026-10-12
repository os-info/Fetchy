package recover

import (
	"bytes"
	"testing"
)

func TestParseSectorRanges(t *testing.T) {
	tests := []struct {
		input    string
		expected []SectorRange
		wantErr  bool
	}{
		{
			input:    "0:512",
			expected: []SectorRange{{0, 512}},
		},
		{
			input:    "0:1M,1048576:4096",
			expected: []SectorRange{{0, 1048576}, {1048576, 4096}},
		},
		{
			input:    "2G:512M",
			expected: []SectorRange{{2 * 1024 * 1024 * 1024, 512 * 1024 * 1024}},
		},
		{
			input:    "100K:200K, 500K:300K",
			expected: []SectorRange{{100 * 1024, 200 * 1024}, {500 * 1024, 300 * 1024}},
		},
		{
			input:   "",
			wantErr: true,
		},
		{
			input:   "0", // missing length
			wantErr: true,
		},
		{
			input:   "0:-100", // negative length
			wantErr: true,
		},
	}

	for _, tt := range tests {
		ranges, err := ParseSectorRanges(tt.input)
		if tt.wantErr {
			if err == nil {
				t.Errorf("ParseSectorRanges(%q): expected error", tt.input)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseSectorRanges(%q): unexpected error: %v", tt.input, err)
			continue
		}
		if len(ranges) != len(tt.expected) {
			t.Errorf("ParseSectorRanges(%q): got %d ranges, want %d", tt.input, len(ranges), len(tt.expected))
			continue
		}
		for i, r := range ranges {
			if r.Offset != tt.expected[i].Offset || r.Length != tt.expected[i].Length {
				t.Errorf("ParseSectorRanges(%q)[%d]: got {%d,%d}, want {%d,%d}",
					tt.input, i, r.Offset, r.Length, tt.expected[i].Offset, tt.expected[i].Length)
			}
		}
	}
}

func TestReadSectorRanges(t *testing.T) {
	// Create a fake disk with known data
	disk := make([]byte, 10240)
	for i := range disk {
		disk[i] = byte(i % 256)
	}

	reader := bytes.NewReader(disk)
	var out bytes.Buffer

	ranges := []SectorRange{
		{Offset: 0, Length: 100},
		{Offset: 5000, Length: 200},
	}

	written, err := ReadSectorRanges(reader, &out, ranges)
	if err != nil {
		t.Fatalf("ReadSectorRanges failed: %v", err)
	}

	if written != 300 {
		t.Errorf("written = %d, want 300", written)
	}

	data := out.Bytes()
	// First 100 bytes should be 0..99
	for i := 0; i < 100; i++ {
		if data[i] != byte(i%256) {
			t.Errorf("data[%d] = %d, want %d", i, data[i], byte(i%256))
			break
		}
	}
	// Next 200 bytes should be from offset 5000
	for i := 0; i < 200; i++ {
		expected := byte((5000 + i) % 256)
		if data[100+i] != expected {
			t.Errorf("data[%d] = %d, want %d", 100+i, data[100+i], expected)
			break
		}
	}
}

func TestParseSize(t *testing.T) {
	tests := []struct {
		input    string
		expected int64
		wantErr  bool
	}{
		{"1024", 1024, false},
		{"1K", 1024, false},
		{"1k", 1024, false},
		{"1M", 1048576, false},
		{"2G", 2147483648, false},
		{"1T", 1099511627776, false},
		{"", 0, true},
		{"abc", 0, true},
	}

	for _, tt := range tests {
		got, err := parseSize(tt.input)
		if tt.wantErr {
			if err == nil {
				t.Errorf("parseSize(%q): expected error", tt.input)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseSize(%q): unexpected error: %v", tt.input, err)
			continue
		}
		if got != tt.expected {
			t.Errorf("parseSize(%q) = %d, want %d", tt.input, got, tt.expected)
		}
	}
}

func TestDataRunsToRanges(t *testing.T) {
	runs := []DataRunInfo{
		{OffsetCluster: 100, LengthCluster: 10, Sparse: false},
		{OffsetCluster: 0, LengthCluster: 5, Sparse: true},
		{OffsetCluster: 200, LengthCluster: 8, Sparse: false},
	}

	ranges := DataRunsToRanges(4096, runs)
	if len(ranges) != 2 {
		t.Fatalf("expected 2 ranges (sparse skipped), got %d", len(ranges))
	}

	if ranges[0].Offset != 100*4096 || ranges[0].Length != 10*4096 {
		t.Errorf("range 0: got {%d,%d}, want {%d,%d}", ranges[0].Offset, ranges[0].Length, 100*4096, 10*4096)
	}
	if ranges[1].Offset != 200*4096 || ranges[1].Length != 8*4096 {
		t.Errorf("range 1: got {%d,%d}, want {%d,%d}", ranges[1].Offset, ranges[1].Length, 200*4096, 8*4096)
	}
}
