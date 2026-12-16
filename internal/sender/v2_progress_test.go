package sender

import (
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/chunk"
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
// The probe is asynchronous now: the piece body must stay out of the
// scheduler until the answer, and a late have must leave it out entirely.
func TestAsyncProbe_LateHaveDoesNotEnqueue(t *testing.T) {
	x := &v2xfer{
		s:      &Sender{},
		sched:  NewScheduler(state.NewBitfield(1), 1, 4<<20),
		pieces: map[uint32]*pieceSend{0: {hashGen: 1, probing: true, probeAt: time.Now()}},
	}
	x.releaseProbes(time.Second) // not due yet
	time.Sleep(80 * time.Millisecond)
	x.sched.MarkHave(0)
	x.releaseProbes(time.Second)
	if ps := x.pieces[0]; ps.queued {
		t.Fatal("probe answered with have must not queue the piece body")
	}
}

func TestAsyncProbe_RejectEnqueues(t *testing.T) {
	blk := chunk.Block{Piece: 0, Offset: 0, Length: 4, Data: []byte("abcd"), LastInPiece: true}
	x := &v2xfer{
		s:      &Sender{},
		sched:  NewScheduler(state.NewBitfield(1), 1, 4<<20),
		pieces: map[uint32]*pieceSend{0: {hashGen: 1, probing: true, blocks: []chunk.Block{blk}}},
	}
	x.onReject(0)
	if x.sched.hasPiece(0) {
		t.Fatal("reject must not mark have")
	}
	if !x.probeRejected(0) {
		t.Fatal("reject not recorded")
	}
	got, ok := x.sched.Next()
	if !ok || got.Piece != 0 {
		t.Fatalf("rejected probe must queue the body, got %+v ok=%v", got, ok)
	}
	x.onReject(0) // duplicate reject: no second copy
	if _, ok := x.sched.Next(); ok {
		t.Fatal("duplicate reject queued the body twice")
	}
}

func TestAsyncProbe_TimeoutEnqueues(t *testing.T) {
	blk := chunk.Block{Piece: 0, Offset: 0, Length: 4, Data: []byte("abcd"), LastInPiece: true}
	x := &v2xfer{
		s:      &Sender{},
		sched:  NewScheduler(state.NewBitfield(1), 1, 4<<20),
		pieces: map[uint32]*pieceSend{0: {hashGen: 1, probing: true, probeAt: time.Now().Add(-time.Minute), blocks: []chunk.Block{blk}}},
	}
	x.releaseProbes(30 * time.Second)
	if _, ok := x.sched.Next(); !ok {
		t.Fatal("unanswered probe past the deadline must queue the body")
	}
}
