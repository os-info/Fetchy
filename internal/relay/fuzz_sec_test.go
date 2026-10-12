package relay

import "testing"

func FuzzParseClientHello(f *testing.F) {
	f.Add([]byte{0x01, 0x00, 0x00, 0x00})
	f.Add([]byte{0x16, 0x03, 0x03})
	f.Add([]byte{0x01, 0x00, 0x00, 0x26,
		0x03, 0x03,
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
		16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
		0, 0, 2, 0x13, 0x01, 1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 1<<16 {
			body = body[:1<<16]
		}
		_, _ = parseClientHello(body)
	})
}
