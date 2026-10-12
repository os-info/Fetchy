package ntfs

import (
	"bytes"
	"testing"
)

func FuzzParseBootSector(f *testing.F) {
	seed := make([]byte, 512)
	copy(seed[3:11], []byte("NTFS    "))
	seed[0x0B], seed[0x0C] = 0x00, 0x02 // 512 bytes/sector
	seed[0x0D] = 8                      // 8 sectors/cluster
	f.Add(seed)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			data = data[:4096]
		}
		_, _ = ParseBootSector(bytes.NewReader(data))
	})
}

func FuzzParseMFTEntry(f *testing.F) {
	rec := make([]byte, 1024)
	copy(rec[0:4], "FILE")
	f.Add(rec)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			data = data[:64<<10]
		}
		buf := make([]byte, len(data))
		copy(buf, data) // ParseMFTEntry mutates via applyFixups
		_, _ = ParseMFTEntry(buf)
	})
}
