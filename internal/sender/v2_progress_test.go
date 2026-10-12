package sender

import (
	"context"
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/state"
)

func TestCountBlock_IgnoresRetransmit(t *testing.T) {
	x := &v2xfer{counted: make(map[uint32]map[blockKey]struct{})}
	if !x.countBlock(0, 0, 1024) {
		t.Fatal("first write should count")
	}
	if x.countBlock(0, 0, 1024) {
		t.Fatal("retransmit must not count")
	}
	if got := x.sent.Load(); got != 1024 {
		t.Fatalf("sent=%d", got)
	}
}

func TestEmitProgress_CapsAtTotal(t *testing.T) {
	var last int64
	x := &v2xfer{
		s: &Sender{config: Config{OnProgress: func(n, _ int64, _ string) { last = n }}},
		m: &manifest.Manifest{TotalSize: 1000},
	}
	x.sent.Store(1500)
	x.emitProgress()
	if last != 1000 {
		t.Fatalf("progress %d, want 1000", last)
	}
}

// A WAN have/reject often arrives after 50ms (FRA→IAD is ~80–100ms RTT).
// waitProbe must still be waiting so the piece body is not enqueued.
func TestWaitProbe_WaitsForHaveBeyond50ms(t *testing.T) {
	x := &v2xfer{
		sched:  NewScheduler(state.NewBitfield(1), 1, 4<<20),
		pieces: map[uint32]*pieceSend{0: {hashGen: 1}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() {
		time.Sleep(80 * time.Millisecond)
		x.sched.MarkHave(0)
	}()
	started := time.Now()
	x.waitProbe(ctx, 0)
	elapsed := time.Since(started)
	if elapsed < 70*time.Millisecond {
		t.Fatalf("waitProbe returned after %v, before the delayed have", elapsed)
	}
	if !x.sched.hasPiece(0) {
		t.Fatal("waitProbe returned without a have — would re-send the piece")
	}
}

func TestWaitProbe_ReturnsOnReject(t *testing.T) {
	x := &v2xfer{
		sched:  NewScheduler(state.NewBitfield(1), 1, 4<<20),
		pieces: map[uint32]*pieceSend{0: {hashGen: 1}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() {
		time.Sleep(20 * time.Millisecond)
		x.onReject(0)
	}()
	x.waitProbe(ctx, 0)
	if x.sched.hasPiece(0) {
		t.Fatal("reject must not mark have")
	}
	if !x.probeRejected(0) {
		t.Fatal("waitProbe returned without reject")
	}
}
