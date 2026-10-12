package sender

import (
	"testing"
	"time"

	"github.com/os-info/Fetchy/internal/chunk"
	"github.com/os-info/Fetchy/internal/state"
)

func TestScheduler_SkipsHaveAndHonorsCredit(t *testing.T) {
	have := state.NewBitfield(3)
	have.Set(0)
	s := NewScheduler(have, 3, 5)
	s.EnqueueFile(0, []chunk.Block{
		{Piece: 0, Offset: 0, Length: 4, Data: []byte("xxxx"), LastInPiece: true},
		{Piece: 1, Offset: 0, Length: 4, Data: []byte("yyyy"), LastInPiece: true},
		{Piece: 2, Offset: 0, Length: 4, Data: []byte("zzzz"), LastInPiece: true},
	})
	b, ok := s.Next()
	if !ok || b.Piece != 1 {
		t.Fatalf("first missing: %+v ok=%v", b, ok)
	}
	_, ok = s.Next()
	if ok {
		t.Fatal("credit 5-4=1, next 4-byte block must wait")
	}
	s.AddCredit(4)
	b, ok = s.Next()
	if !ok || b.Piece != 2 {
		t.Fatalf("after credit: %+v", b)
	}
}

func TestScheduler_WaitBlocksWhenOnlyClaimed(t *testing.T) {
	s := NewScheduler(state.NewBitfield(1), 1, 100)
	s.EnqueueFile(0, []chunk.Block{
		{Piece: 0, Offset: 0, Length: 4, Data: []byte("xxxx"), LastInPiece: false},
		{Piece: 0, Offset: 4, Length: 4, Data: []byte("yyyy"), LastInPiece: true},
	})
	if _, ok := s.Next(); !ok {
		t.Fatal("expected first block")
	}
	if _, ok := s.Next(); ok {
		t.Fatal("claimed piece must not be taken by Next")
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		s.wait(stop)
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("wait returned while only claimed blocks remain")
	case <-time.After(40 * time.Millisecond):
	}
	s.MarkHave(0)
	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		close(stop)
		t.Fatal("wait did not return after have")
	}
}

func TestScheduler_RequeueOnDrop(t *testing.T) {
	s := NewScheduler(state.NewBitfield(1), 1, 100)
	blk := chunk.Block{Piece: 0, Offset: 0, Length: 2, Data: []byte("ab"), LastInPiece: true}
	s.EnqueueFile(0, []chunk.Block{blk})
	got, _ := s.Next()
	s.Requeue(got)
	got2, ok := s.Next()
	if !ok || got2.Piece != 0 {
		t.Fatal("requeued block missing")
	}
}
