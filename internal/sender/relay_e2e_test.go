package sender

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/receiver"
	"github.com/os-info/Fetchy/internal/relay"
	"github.com/os-info/Fetchy/internal/relaytoken"
	"github.com/os-info/Fetchy/internal/transport"
)

func writeRelayToken(t *testing.T, dir, slot string) relaytoken.Token {
	t.Helper()
	secret, err := transport.GeneratePSK(32)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := relaytoken.Format(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, slot+".token")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	tok, err := relaytoken.ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func startTestRelay(t *testing.T, store *relaytoken.Store) *relay.Relay {
	t.Helper()
	r, err := relay.New(relay.Config{ListenTCP: []int{0}, Tokens: store})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(func() { _ = r.Close() })
	errCh := make(chan error, 1)
	go func() { errCh <- r.Start(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for r.FirstAddr() == "" {
		select {
		case err := <-errCh:
			t.Fatal(err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("relay did not bind")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return r
}

func waitRelayParked(t *testing.T, r *relay.Relay, slot string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for r.Parked(slot) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("slot %s never parked", slot)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestEndToEndThroughRelay(t *testing.T) {
	dir := t.TempDir()
	tok := writeRelayToken(t, dir, "lab-ams")
	store, err := relaytoken.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	rel := startTestRelay(t, store)

	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	payload := bytes.Repeat([]byte("rel"), 20_000)
	src := filepath.Join(srcDir, "f.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv := receiver.NewReceiver(receiver.Config{
		OutputDir:  dstDir,
		PSK:        psk,
		Relay:      rel.FirstAddr(),
		RelayToken: tok,
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.ReceiveOne(ctx) }()

	waitRelayParked(t, rel, "lab-ams")

	s := NewSender(Config{
		Address:     rel.FirstAddr(),
		PSK:         psk,
		Slot:        "lab-ams",
		PieceSize:   256 << 10,
		BlockSize:   16 << 10,
		Connections: 1,
	})
	sendCtx, sendCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer sendCancel()
	if _, err := s.Send(sendCtx, src); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(filepath.Join(dstDir, "f.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("roundtrip mismatch err=%v n=%d", err, len(got))
	}
}

func TestEndToEndThroughRelay_NoSlotSingleCollector(t *testing.T) {
	dir := t.TempDir()
	tok := writeRelayToken(t, dir, "lab-ams")
	store, err := relaytoken.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	rel := startTestRelay(t, store)

	psk := bytes.Repeat([]byte("k"), 32)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	payload := []byte("single-collector")
	src := filepath.Join(srcDir, "g.bin")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}

	recv := receiver.NewReceiver(receiver.Config{
		OutputDir:  dstDir,
		PSK:        psk,
		Relay:      rel.FirstAddr(),
		RelayToken: tok,
	})
	if err := recv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- recv.ReceiveOne(ctx) }()
	waitRelayParked(t, rel, "lab-ams")

	s := NewSender(Config{
		Address:     rel.FirstAddr(),
		PSK:         psk,
		PieceSize:   256 << 10,
		BlockSize:   16 << 10,
		Connections: 1,
	})
	sendCtx, sendCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer sendCancel()
	if _, err := s.Send(sendCtx, src); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "g.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("roundtrip mismatch err=%v", err)
	}
}
