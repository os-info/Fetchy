package protocol

import "testing"

func TestProbeHintRoundTrip(t *testing.T) {
	flags, bits, err := DecodeProbeHint(EncodeProbeHint(ProbeHintExact, []byte{0xa5, 0x01}), 9)
	if err != nil || flags != ProbeHintExact || len(bits) != 2 || bits[0] != 0xa5 {
		t.Fatalf("flags=%d bits=%x err=%v", flags, bits, err)
	}
	if flags, bits, err := DecodeProbeHint(EncodeProbeHint(0, nil), 9); err != nil || flags != 0 || bits != nil {
		t.Fatalf("no-info hint: flags=%d bits=%x err=%v", flags, bits, err)
	}
	if _, _, err := DecodeProbeHint(EncodeProbeHint(ProbeHintExact, []byte{1}), 9); err == nil {
		t.Fatal("short bits accepted")
	}
	if _, _, err := DecodeProbeHint([]byte{0, 1}, 9); err == nil {
		t.Fatal("version 0 accepted")
	}
	// A later version may append fields after the bits.
	if _, bits, err := DecodeProbeHint([]byte{2, ProbeHintExact, 0xff, 0x01, 0xee}, 9); err != nil || len(bits) != 2 {
		t.Fatalf("v2 hint: bits=%x err=%v", bits, err)
	}
}
