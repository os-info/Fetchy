package protocol

import "fmt"

// Probe hint (send window P3).
//
// A sender that understands the hint sets JoinCapProbeHint in the role byte
// of its first join. A receiver that understands it answers that join with a
// FrameProbeHint before the bitfield; older receivers ignore the role bits
// and send the bitfield first, so the sender knows which kind it talks to
// without a round trip. Older senders never set the bit and never see the
// frame.
//
// Payload: version (1) | flags | maybe-bits. With ProbeHintExact set, bit i
// (same layout as the have bitfield) is clear when the receiver holds no
// data at all for piece i (absent file, beyond EOF, or a hole), so a probe
// hash cannot match unless the piece is all zeros. A clear flag means "no
// information": probe everything, as before.
const (
	FrameProbeHint FrameType = 15

	JoinRoleSender   uint8 = 1
	JoinCapProbeHint uint8 = 0x80

	ProbeHintVersion uint8 = 1
	ProbeHintExact   uint8 = 1 << 0
)

// EncodeProbeHint encodes a probe hint. bits may be nil when flags has no
// ProbeHintExact.
func EncodeProbeHint(flags uint8, bits []byte) []byte {
	out := make([]byte, 2+len(bits))
	out[0] = ProbeHintVersion
	out[1] = flags
	copy(out[2:], bits)
	return out
}

// DecodeProbeHint parses a probe hint for pieceCount pieces. Later versions
// may append fields after the bits; they are ignored.
func DecodeProbeHint(p []byte, pieceCount int) (flags uint8, bits []byte, err error) {
	if len(p) < 2 {
		return 0, nil, fmt.Errorf("probe hint payload: want >= 2 bytes, got %d", len(p))
	}
	if p[0] < 1 {
		return 0, nil, fmt.Errorf("probe hint version %d", p[0])
	}
	flags = p[1]
	if flags&ProbeHintExact == 0 {
		return flags, nil, nil
	}
	want := (pieceCount + 7) / 8
	if len(p)-2 < want || (p[0] == ProbeHintVersion && len(p)-2 != want) {
		return 0, nil, fmt.Errorf("probe hint bits: want %d bytes, got %d", want, len(p)-2)
	}
	return flags, p[2 : 2+want], nil
}
