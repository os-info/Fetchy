package transport

import (
	"bytes"
	"testing"
)

func FuzzReadPrefixed(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 'x'})
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0x08, 0, 0, 0}) // claimed 128 MB
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			data = data[:1<<20]
		}
		_, _ = readPrefixed(bytes.NewReader(data), uint32(64<<10))
		_, _ = readPrefixed(bytes.NewReader(data), MaxV2FrameSize)
	})
}
