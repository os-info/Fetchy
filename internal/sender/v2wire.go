package sender

import (
	"context"
	"log"
	"strings"
	"sync/atomic"
	"time"

	"github.com/os-info/Fetchy/internal/chunk"
	"github.com/os-info/Fetchy/internal/compress"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/transport"
)

// wireStats counts data-frame bytes: raw is the block bytes, sent is the
// bytes that carried them (fewer with LZ4 or zero frames; frame headers
// are not counted in either).
type wireStats struct {
	raw, sent atomic.Int64
}

// WireStats reports the block bytes this Sender has written and the
// bytes that carried them. They differ only when --compress or
// --skip-zero was negotiated.
func (s *Sender) WireStats() (raw, sent int64) {
	return s.wire.raw.Load(), s.wire.sent.Load()
}

// wireWriter encodes and paces the data frames of one writer goroutine.
type wireWriter struct {
	x        *v2xfer
	fc       transport.Framer
	w        *connWatch
	feat     protocol.DataFeatures
	lz4      compress.LZ4Block
	lastPing time.Time
}

func (x *v2xfer) newWireWriter(fc transport.Framer, w *connWatch) *wireWriter {
	return &wireWriter{x: x, fc: fc, w: w, feat: x.feat}
}

// encode picks the frame for one block. Without negotiated features it is
// always the plain FramePiece frame main has always sent. Hashes are never
// taken here: the reader hashed the original bytes already.
func (ww *wireWriter) encode(blk chunk.Block) (protocol.FrameType, []byte) {
	typ, payload := ww.encodeFrame(blk)
	body := len(blk.Data) // block bytes carried, without the 12-byte header
	switch typ {
	case protocol.FramePieceLZ4:
		body = len(payload) - 12
	case protocol.FrameZero:
		body = 0
	}
	ww.x.s.wire.raw.Add(int64(len(blk.Data)))
	ww.x.s.wire.sent.Add(int64(body))
	return typ, payload
}

func (ww *wireWriter) encodeFrame(blk chunk.Block) (protocol.FrameType, []byte) {
	if ww.feat.ZeroBlocks && compress.IsZero(blk.Data) {
		return protocol.FrameZero, protocol.EncodeZero(blk.Piece, blk.Offset, blk.Length)
	}
	if ww.feat.LZ4 {
		if out, ok := ww.lz4.Encode(blk.Data); ok {
			return protocol.FramePieceLZ4, protocol.EncodePieceLZ4(blk.Piece, blk.Offset, blk.Length, out)
		}
	}
	return protocol.FramePiece, protocol.EncodePiece(blk.Piece, blk.Offset, blk.Length, blk.Data)
}

// pace waits on the send's shared limiter for one frame of n payload bytes
// (plus the 5-byte frame header). Every data connection draws from the same
// bucket, so --rate-limit caps the sum. While it waits the connection's
// piece deadline is held: slowness we chose is not a lost piece. When the
// peer has been silent for a third of the idle timeout it first sends a
// keepalive, which the receiver echoes, so a slow but steady send is not
// torn down as idle.
func (ww *wireWriter) pace(ctx context.Context, n int) error {
	l := ww.x.s.config.Limiter
	if l == nil || l.Rate() == 0 {
		return nil
	}
	idle := ww.x.s.config.idleTimeout()
	now := time.Now()
	if now.Sub(time.Unix(0, ww.w.lastR.Load())) >= idle/3 && now.Sub(ww.lastPing) >= idle/3 {
		_ = ww.fc.SetWriteDeadline(now.Add(30 * time.Second))
		if err := ww.fc.WriteMessage(nil); err != nil {
			return err
		}
		ww.lastPing = now
		ww.w.noteWrite()
	}
	ww.w.pacing.Store(true)
	defer ww.w.pacing.Store(false)
	return l.Wait(ctx, int64(n)+5)
}

// noteMissingFeatures prints one line when the receiver did not grant a
// requested data frame: the send goes on with plain frames.
func (s *Sender) noteMissingFeatures(want protocol.DataFeatures) {
	var missing []string
	if want.LZ4 && !s.features.LZ4 {
		missing = append(missing, "--compress")
	}
	if want.ZeroBlocks && !s.features.ZeroBlocks {
		missing = append(missing, "--skip-zero")
	}
	if len(missing) == 0 {
		return
	}
	s.featNote.Do(func() {
		msg := "note: receiver does not support " + strings.Join(missing, " and ") + "; sending uncompressed"
		if s.config.OnStatus != nil {
			s.config.OnStatus(msg)
		} else {
			log.Print(msg)
		}
	})
}
