package receiver

import (
	"fmt"
	"sync"

	"github.com/os-info/Fetchy/internal/compress"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/protocol"
)

// maxBlock is the largest block this session accepts in a coded frame:
// the manifest's block size, which the handshake bounded to 1 MiB.
func (s *v2Session) maxBlock() int {
	if b := s.m.BlockSize; b > 0 && b <= manifest.MaxBlockSize {
		return int(b)
	}
	return manifest.MaxBlockSize
}

// zeroBlocks is shared, read-only zero data for FrameZero writes.
var (
	zeroOnce sync.Once
	zeroData []byte
)

func zeros(n int) []byte {
	zeroOnce.Do(func() { zeroData = make([]byte, manifest.MaxBlockSize) })
	return zeroData[:n]
}

// handleCodedPiece decodes an LZ4 or zero-block frame into the original
// bytes and writes them like a plain piece frame. Frames the handshake did
// not grant, lengths outside the session's block size or the piece, and
// LZ4 data that does not expand to exactly the declared length all end
// the session before anything is written. The per-piece verify (re-read
// and SHA-256 of the dest) and the final hash then run on the written
// bytes as for any other frame.
func (s *v2Session) handleCodedPiece(typ protocol.FrameType, payload []byte) error {
	switch typ {
	case protocol.FramePieceLZ4:
		if !s.feat.LZ4 {
			return fmt.Errorf("lz4 piece frame not negotiated")
		}
		piece, offset, rawLen, comp, err := protocol.DecodePieceLZ4(payload)
		if err != nil {
			return fmt.Errorf("invalid lz4 piece frame: %w", err)
		}
		if err := s.checkCodedSpan(piece, offset, rawLen); err != nil {
			return err
		}
		data, err := compress.DecodeLZ4Block(comp, int(rawLen), s.maxBlock())
		if err != nil {
			return fmt.Errorf("piece %d offset %d: %w", piece, offset, err)
		}
		return s.writeBlock(piece, offset, rawLen, data)
	case protocol.FrameZero:
		if !s.feat.ZeroBlocks {
			return fmt.Errorf("zero-block frame not negotiated")
		}
		piece, offset, length, err := protocol.DecodeZero(payload)
		if err != nil {
			return fmt.Errorf("invalid zero-block frame: %w", err)
		}
		if err := s.checkCodedSpan(piece, offset, length); err != nil {
			return err
		}
		// Write the zeros: the dest may hold stale bytes from an earlier
		// run, so a hole or a skipped range is never assumed to read as 0.
		return s.writeBlock(piece, offset, length, zeros(int(length)))
	}
	return fmt.Errorf("unexpected frame type %d", typ)
}

func (s *v2Session) checkCodedSpan(piece, offset, length uint32) error {
	if length == 0 || int(length) > s.maxBlock() {
		return fmt.Errorf("piece %d: block length %d outside 1..%d", piece, length, s.maxBlock())
	}
	_, _, pieceLen, ok := s.m.PieceSpan(piece)
	if !ok {
		return fmt.Errorf("unknown piece %d", piece)
	}
	if int64(offset)+int64(length) > pieceLen {
		return fmt.Errorf("piece %d block exceeds span", piece)
	}
	return nil
}
