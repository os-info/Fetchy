package receiver

import (
	"fmt"
	"os"

	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/state"
	"github.com/os-info/Fetchy/internal/transport"
)

// maxHintExtents bounds the hole scan per file; a more fragmented file is
// reported as "may match" everywhere (probe, the old behaviour).
const maxHintExtents = 1 << 20

// probeHintPayload builds the FrameProbeHint payload for the current dest
// state: a piece's bit is set when it is not yet have and its dest region
// holds any data. Pieces whose region is absent or a hole cannot match a
// probe (unless all zeros, which the sender checks), so the sender sends
// their blocks without a probe round trip. The hint only saves work; a
// wrong bit costs a probe or a resend, never integrity: every piece is
// still verified by SHA-256 before have.
func (s *v2Session) probeHintPayload() []byte {
	n := s.m.TotalPieces
	if (n+7)/8+3 > transport.MaxV2FrameSize || s.writer == nil {
		return protocol.EncodeProbeHint(0, nil)
	}
	s.mu.Lock()
	have := s.have.Bytes()
	s.mu.Unlock()
	haveBF, err := state.ParseBitfield(n, have)
	if err != nil {
		return protocol.EncodeProbeHint(0, nil)
	}
	maybe := state.NewBitfield(n)
	for fi := range s.m.Files {
		f := s.m.Files[fi]
		if f.IsDir || f.Size == 0 || f.PieceCount == 0 {
			continue
		}
		base, ok := s.m.GlobalPiece(fi, 0)
		if !ok {
			continue
		}
		ext, ok := s.destExtents(fi, f.Size)
		j := 0
		for k := 0; k < f.PieceCount; k++ {
			p := base + uint32(k)
			if haveBF.Has(p) {
				continue
			}
			if !ok {
				maybe.Set(p)
				continue
			}
			_, off, length, ok2 := s.m.PieceSpan(p)
			if !ok2 {
				maybe.Set(p)
				continue
			}
			end := off + length
			for j < len(ext) && ext[j][1] <= off {
				j++
			}
			if j < len(ext) && ext[j][0] < end {
				maybe.Set(p)
			}
		}
	}
	return protocol.EncodeProbeHint(protocol.ProbeHintExact, maybe.Bytes())
}

// destExtents lists the data extents [start, end) of file fi's dest, clipped
// to size. ok=false means unknown (treat every piece as possibly present).
func (s *v2Session) destExtents(fi int, size int64) ([][2]int64, bool) {
	path, err := s.writer.OutputPath(fi)
	if err != nil {
		return nil, false
	}
	if err := destWithinRoot(s.writer.outputDir, path); err != nil {
		return nil, false
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, true // nothing written yet
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	if fd, err := f.Stat(); err != nil || !os.SameFile(info, fd) {
		return nil, false
	}
	end := info.Size()
	if end > size {
		end = size
	}
	return dataExtents(f, end)
}

// sendProbeHint writes the hint frame (before the bitfield).
func (s *v2Session) sendProbeHint(conn transport.Framer) error {
	if err := writeFrame(conn, protocol.FrameProbeHint, s.probeHintPayload()); err != nil {
		return fmt.Errorf("failed to send probe hint: %w", err)
	}
	return nil
}
