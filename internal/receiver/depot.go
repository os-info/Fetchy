package receiver

import (
	"context"
	"fmt"

	"github.com/os-info/Fetchy/internal/depot"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/transport"
)

func (r *Receiver) handleGet(ctx context.Context, conn transport.Framer, h *protocol.Handshaker, sessionID string) error {
	if r.config.DepotRoot == "" {
		_ = h.SendReject("depot not enabled")
		return fmt.Errorf("depot not enabled")
	}
	if h.Path() == "" {
		ents, err := depot.List(r.config.DepotRoot, "")
		if err != nil {
			_ = h.SendReject("not found")
			return err
		}
		out := make([]protocol.DepotEntry, len(ents))
		for i, e := range ents {
			out[i] = protocol.DepotEntry{Path: e.Path, Size: e.Size, Dir: e.Dir}
		}
		return h.SendAccept(out)
	}
	abs, err := depot.ResolveFile(r.config.DepotRoot, h.Path())
	if err != nil {
		_ = h.SendReject("not found")
		return err
	}
	if err := h.SendAccept(nil); err != nil {
		return err
	}
	piece := h.PieceSize()
	if piece == 0 {
		piece = 4 << 20
	}
	block := h.BlockSize()
	if block == 0 {
		block = 256 << 10
	}
	if r.config.OnDepotSend == nil {
		return fmt.Errorf("depot send not configured")
	}
	return r.config.OnDepotSend(ctx, conn, sessionID, piece, block, abs)
}
