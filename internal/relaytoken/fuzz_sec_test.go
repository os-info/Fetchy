package relaytoken

import "testing"

func FuzzParseBytes(f *testing.F) {
	f.Add([]byte(Magic + "\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"))
	f.Add([]byte("not-a-token\n"))
	f.Add([]byte(Magic + "\nshort\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			data = data[:1<<16]
		}
		_, _ = ParseBytes("lab-ams", data)
	})
}
