package protocol

import "testing"

func FuzzDecode(f *testing.F) {
	f.Add([]byte{0x01, '{', '}'})
	f.Add([]byte{0x01})
	f.Add([]byte{})
	f.Add([]byte{0x05, '[', ']'})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			data = data[:1<<20]
		}
		_, _ = Decode(data)
	})
}

func FuzzDecodeFrameAll(f *testing.F) {
	f.Add([]byte{1, 0, 0, 0})
	f.Add(EncodeJoin([16]byte{}, 1))
	f.Add(EncodePiece(1, 0, 4, []byte("abcd")))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxV2Payload {
			data = data[:MaxV2Payload]
		}
		_, _ = DecodeFrame(data)
		_, _, _ = DecodeJoin(data)
		_, _ = DecodeHave(data)
		_, _ = DecodeCredit(data)
		_, _, _, _, _ = DecodePiece(data)
		_, _, _, _ = DecodeRequest(data)
		_, _, _, _ = DecodeReject(data)
		_, _, _ = DecodeHash(data)
		_, _ = DecodeComplete(data)
		_, _ = DecodeDigest(data)
	})
}
