package receiver

import (
	"context"
	"errors"
	"testing"
	"time"
)

// An idle --port receiver must return when its context is cancelled
// (Ctrl-C / SIGTERM). Before 1.4.6 it stayed blocked in Accept.
func TestReceiver_IdlePortStopsOnCancel(t *testing.T) {
	psk := make([]byte, 32)
	for name, run := range map[string]func(*Receiver, context.Context) error{
		"Start":      (*Receiver).Start,
		"ReceiveOne": (*Receiver).ReceiveOne,
	} {
		t.Run(name, func(t *testing.T) {
			r := NewReceiver(Config{ListenAddr: "127.0.0.1:0", OutputDir: t.TempDir(), PSK: psk})
			if err := r.Listen(); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- run(r, ctx) }()
			time.Sleep(100 * time.Millisecond)
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("err = %v, want context.Canceled", err)
				}
			case <-time.After(3 * time.Second):
				r.Close()
				t.Fatal("receiver still blocked in Accept 3s after cancel")
			}
		})
	}
}

func TestBoundSummary_RelayModeBindsNoPorts(t *testing.T) {
	r := NewReceiver(Config{Relay: "relay.example:443", OutputDir: t.TempDir()})
	if got := r.BoundSummary(); got != "relay (no local ports)" {
		t.Fatalf("BoundSummary = %q", got)
	}
}
