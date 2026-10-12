package getter

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/receiver"
	"github.com/os-info/Fetchy/internal/sender"
	"github.com/os-info/Fetchy/internal/transport"
)

func TestGet_ListAndFile(t *testing.T) {
	psk := bytes.Repeat([]byte("k"), 32)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.bin"), []byte("hello-depot"), 0600); err != nil {
		t.Fatal(err)
	}
	outRecv := t.TempDir()
	r := receiver.NewReceiver(receiver.Config{
		ListenAddr: "127.0.0.1:0",
		OutputDir:  outRecv,
		PSK:        psk,
		DepotRoot:  root,
		OnDepotSend: func(ctx context.Context, conn transport.Framer, sessionID string, piece, block uint32, absPath string) error {
			s := sender.NewSender(sender.Config{Connections: 1, PieceSize: int64(piece), BlockSize: int64(block)})
			return s.SendOn(ctx, conn, sessionID, piece, block, absPath)
		},
	})
	if err := r.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Start(ctx)
	time.Sleep(50 * time.Millisecond)
	addr := r.Addr()
	if addr == "" {
		t.Fatal("no addr")
	}

	ents, err := List(ctx, Config{Address: addr, PSK: psk})
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 || ents[0].Path != "a.bin" || ents[0].Size != 11 {
		t.Fatalf("list %+v", ents)
	}

	dest := t.TempDir()
	if err := Get(ctx, Config{Address: addr, PSK: psk, Output: dest}, "a.bin"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dest, "a.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "hello-depot" {
		t.Fatalf("got %q", b)
	}

	if err := Get(ctx, Config{Address: addr, PSK: psk, Output: dest}, "../etc/passwd"); err == nil {
		t.Fatal("traversal must fail")
	}
}
