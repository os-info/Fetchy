package protocol

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestDecodeFrame_Keepalive(t *testing.T) {
	f, err := DecodeFrame(nil)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != 0 || f.Payload != nil {
		t.Fatalf("keepalive: got type=%d payload=%v", f.Type, f.Payload)
	}
	enc, err := EncodeFrame(Frame{})
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) != 0 {
		t.Fatalf("keepalive encode want empty, got %d bytes", len(enc))
	}
}

func TestEncodeDecode_Join(t *testing.T) {
	var id [16]byte
	copy(id[:], []byte("0123456789abcdef"))
	inner, err := EncodeFrame(Frame{Type: FrameJoin, Payload: EncodeJoin(id, 1)})
	if err != nil {
		t.Fatal(err)
	}
	if inner[0] != byte(FrameJoin) {
		t.Fatalf("type byte = %d", inner[0])
	}
	f, err := DecodeFrame(inner)
	if err != nil {
		t.Fatal(err)
	}
	gotID, role, err := DecodeJoin(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if gotID != id || role != 1 {
		t.Fatalf("join decode: id=%q role=%d", gotID, role)
	}
}

func TestV2DoesNotJSONMarshalChunkData(t *testing.T) {
	inner, _ := EncodeFrame(Frame{Type: FramePiece, Payload: EncodePiece(0, 0, 4, []byte("abcd"))})
	if inner[0] != byte(FramePiece) {
		t.Fatal("data plane must start with binary type, not JSON '{'")
	}
	if inner[0] == '{' {
		t.Fatal("JSON chunk path is forbidden on v2")
	}
}

func TestEncodeDecode_PieceRoundTrip(t *testing.T) {
	data := bytes.Repeat([]byte{0xab}, 256)
	payload := EncodePiece(7, 1024, uint32(len(data)), data)
	inner, err := EncodeFrame(Frame{Type: FramePiece, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	f, err := DecodeFrame(inner)
	if err != nil {
		t.Fatal(err)
	}
	p, off, n, got, err := DecodePiece(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if p != 7 || off != 1024 || n != uint32(len(data)) || !bytes.Equal(got, data) {
		t.Fatalf("piece = %d/%d/%d len=%d", p, off, n, len(got))
	}
}

func TestEncodeFrame_RejectsOversize(t *testing.T) {
	big := make([]byte, MaxV2Payload) // type + this would exceed
	_, err := EncodeFrame(Frame{Type: FramePiece, Payload: big})
	if err == nil {
		t.Fatal("expected oversize error")
	}
}

func TestDecodeFrame_RejectsBadPieceLen(t *testing.T) {
	buf := make([]byte, 12)
	binary.BigEndian.PutUint32(buf[0:4], 1)
	binary.BigEndian.PutUint32(buf[4:8], 0)
	binary.BigEndian.PutUint32(buf[8:12], 99) // claims 99 bytes, none follow
	_, _, _, _, err := DecodePiece(buf)
	if err == nil {
		t.Fatal("expected length mismatch")
	}
}

func TestEncodeDecode_HashAndComplete(t *testing.T) {
	var sum [32]byte
	sum[0] = 0xff
	f, err := DecodeFrame(mustEncode(t, FrameHash, EncodeHash(3, sum)))
	if err != nil {
		t.Fatal(err)
	}
	p, got, err := DecodeHash(f.Payload)
	if err != nil || p != 3 || got != sum {
		t.Fatalf("hash: p=%d sum=%x err=%v", p, got, err)
	}
	f, err = DecodeFrame(mustEncode(t, FrameComplete, EncodeComplete(1)))
	if err != nil {
		t.Fatal(err)
	}
	ok, err := DecodeComplete(f.Payload)
	if err != nil || ok != 1 {
		t.Fatalf("complete=%d err=%v", ok, err)
	}
}

func TestSessionIDBytes_UUIDAndHashFallback(t *testing.T) {
	id := "550e8400-e29b-41d4-a716-446655440000"
	got := SessionIDBytes(id)
	want := [16]byte{0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00, 0x00}
	if got != want {
		t.Fatalf("uuid: got %x want %x", got, want)
	}
	hashed := SessionIDBytes("not-a-uuid")
	if hashed == ([16]byte{}) {
		t.Fatal("hash fallback should be non-zero")
	}
	if SessionIDBytes("not-a-uuid") != hashed {
		t.Fatal("hash fallback must be deterministic")
	}
}

func mustEncode(t *testing.T, typ FrameType, payload []byte) []byte {
	t.Helper()
	b, err := EncodeFrame(Frame{Type: typ, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	return b
}
