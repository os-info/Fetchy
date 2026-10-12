package sender

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestStartWaitTicker_StopIsIdempotent(t *testing.T) {
	var n atomic.Int32
	stop := startWaitTicker(func(string) { n.Add(1) }, "wait", time.Second)
	stop()
	stop()
	time.Sleep(20 * time.Millisecond)
	if n.Load() != 0 {
		t.Fatalf("ticks before 2s: %d", n.Load())
	}
}

func TestStartWaitTicker_Emits(t *testing.T) {
	got := make(chan string, 2)
	stop := startWaitTicker(func(msg string) { got <- msg }, "Waiting for receiver bitfield", 30*time.Second)
	defer stop()
	select {
	case msg := <-got:
		if !strings.Contains(msg, "Waiting for receiver bitfield") || !strings.Contains(msg, "elapsed") {
			t.Fatalf("tick %q", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("expected a wait tick within 3s")
	}
}
