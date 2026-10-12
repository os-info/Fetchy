package state

import "testing"

func FuzzParseBitfield(f *testing.F) {
	f.Add(9, []byte{0xFF, 0x80})
	f.Add(0, []byte{})
	f.Add(8, []byte{0x00})
	f.Fuzz(func(t *testing.T, n int, raw []byte) {
		if n < 0 || n > 1<<20 {
			return
		}
		if len(raw) > 1<<18 {
			raw = raw[:1<<18]
		}
		b, err := ParseBitfield(n, raw)
		if err == nil && b != nil {
			for i := 0; i < n && i < 64; i++ {
				_ = b.Has(uint32(i))
			}
		}
	})
}
