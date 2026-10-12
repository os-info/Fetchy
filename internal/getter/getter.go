// Package getter pulls files from a receive --depot locker.
package getter

import (
	"context"
	"fmt"

	"github.com/os-info/Fetchy/internal/pathfind"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/receiver"
	"github.com/os-info/Fetchy/internal/transport"
	"github.com/google/uuid"
)

// Config is the pull client.
type Config struct {
	Address string
	PSK     []byte
	KeyID   string
	Output  string
}

// List returns the depot tree (op=get, empty path).
func List(ctx context.Context, cfg Config) ([]protocol.DepotEntry, error) {
	fr, err := dial(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer fr.Close()
	h := protocol.NewHandshaker(fr)
	h.SetGet("")
	_, _, _, _, err = h.ClientHandshake(uuid.New().String(), 4<<20, 256<<10, 1)
	if err != nil {
		return nil, err
	}
	return h.Listing(), nil
}

// Get pulls one regular file into cfg.Output.
func Get(ctx context.Context, cfg Config, rel string) error {
	if cfg.Output == "" {
		return fmt.Errorf("getter: output directory required")
	}
	fr, err := dial(ctx, cfg)
	if err != nil {
		return err
	}
	defer fr.Close()
	h := protocol.NewHandshaker(fr)
	h.SetGet(rel)
	sessionID, piece, block, maxConns, err := h.ClientHandshake(uuid.New().String(), 4<<20, 256<<10, 1)
	if err != nil {
		return err
	}
	_ = piece
	_ = block
	sess := protocol.NewSession(sessionID, "", fr)
	recv := receiver.NewReceiver(receiver.Config{OutputDir: cfg.Output, PSK: cfg.PSK})
	m, err := recv.ReceiveManifest(sess)
	if err != nil {
		return err
	}
	return recv.ReceiveOn(ctx, fr, sessionID, maxConns, m)
}

func dial(ctx context.Context, cfg Config) (transport.Framer, error) {
	ep, err := pathfind.ParseEndpoint(cfg.Address)
	if err != nil {
		return nil, err
	}
	if ep.Pinned {
		return transport.ConnectSNI(ep.String(), cfg.PSK, cfg.KeyID)
	}
	cli, err := transport.DialHTTPSControlSNI(ctx, ep.DialAddr(443), cfg.PSK, cfg.KeyID)
	if err != nil {
		return nil, pathfind.ExplainReach(ep.DialAddr(443), err)
	}
	// Prefer dedicated fetchy on 443 so we do not consume the control stream.
	d := transport.TCPDialer{PSK: cfg.PSK, ServerName: cfg.KeyID, NextProtos: []string{transport.ALPNFetchy}}
	fr, err := d.Dial(ctx, ep.DialAddr(443))
	if err == nil {
		_ = cli.Close()
		return fr, nil
	}
	mux, err := cli.OpenMux(ctx)
	if err != nil {
		cli.Close()
		return nil, err
	}
	return mux, nil
}


