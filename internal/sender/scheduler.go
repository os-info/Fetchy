package sender

import (
	"sync"
	"time"

	"github.com/os-info/Fetchy/internal/chunk"
	"github.com/os-info/Fetchy/internal/state"
)

const maxOutstandingCredit uint32 = 64 << 20

type blockKey struct {
	piece, offset, length uint32
}

// Scheduler walks missing blocks in file order and meters them by receiver credit.
type Scheduler struct {
	mu         sync.Mutex
	cond       *sync.Cond
	have       *state.Bitfield
	pieceCount int
	credit     uint32
	queue      []chunk.Block
	catalog    map[blockKey]chunk.Block
	claimed    map[uint32]struct{}
}

// NewScheduler starts with the receiver's reconstructed have-bitfield and credit grant.
func NewScheduler(have *state.Bitfield, pieceCount int, credit uint32) *Scheduler {
	if have == nil {
		have = state.NewBitfield(pieceCount)
	}
	if credit > maxOutstandingCredit {
		credit = maxOutstandingCredit
	}
	s := &Scheduler{
		have:       have,
		pieceCount: pieceCount,
		credit:     credit,
		catalog:    make(map[blockKey]chunk.Block),
		claimed:    make(map[uint32]struct{}),
	}
	s.cond = sync.NewCond(&s.mu)
	return s
}

// EnqueueFile appends blocks for one file, skipping pieces the receiver already has.
func (s *Scheduler) EnqueueFile(globalBase uint32, blocks []chunk.Block) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = globalBase
	for _, b := range blocks {
		s.catalog[blockKey{b.Piece, b.Offset, b.Length}] = b
		if s.have.Has(b.Piece) {
			continue
		}
		s.queue = append(s.queue, b)
	}
	s.cond.Broadcast()
}

// Next returns the next missing block with enough credit. false if none can be sent now.
func (s *Scheduler) Next() (chunk.Block, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := 0; i < len(s.queue); i++ {
		b := s.queue[i]
		if s.have.Has(b.Piece) {
			s.queue = append(s.queue[:i], s.queue[i+1:]...)
			i--
			continue
		}
		if _, taken := s.claimed[b.Piece]; taken {
			continue
		}
		if s.credit < b.Length {
			return chunk.Block{}, false
		}
		s.queue = append(s.queue[:i], s.queue[i+1:]...)
		s.claimed[b.Piece] = struct{}{}
		s.credit -= b.Length
		return b, true
	}
	return chunk.Block{}, false
}

// Requeue puts a dropped or requested block back at the front of the queue.
func (s *Scheduler) Requeue(b chunk.Block) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.catalog[blockKey{b.Piece, b.Offset, b.Length}] = b
	delete(s.claimed, b.Piece)
	s.queue = append([]chunk.Block{b}, s.queue...)
	s.credit = addCreditCapped(s.credit, b.Length)
	s.cond.Broadcast()
}

// MarkHave records a receiver have-bit. It reports whether the bit was
// newly set so callers can maintain running totals without a full scan.
func (s *Scheduler) MarkHave(piece uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	newly := !s.have.Has(piece)
	s.have.Set(piece)
	delete(s.claimed, piece)
	s.cond.Broadcast()
	return newly
}

// forgetPiece drops queued/catalog blocks for a sealed piece so acquire
// does not retain the whole stream in memory.
func (s *Scheduler) forgetPiece(piece uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.catalog {
		if k.piece == piece {
			delete(s.catalog, k)
		}
	}
	kept := s.queue[:0]
	for _, b := range s.queue {
		if b.Piece != piece {
			kept = append(kept, b)
		}
	}
	s.queue = kept
}

// AddCredit increases send budget, capped at 64 MiB outstanding.
func (s *Scheduler) AddCredit(n uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.credit = addCreditCapped(s.credit, n)
	s.cond.Broadcast()
}

// Done reports whether every piece has been acknowledged.
func (s *Scheduler) Done() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.have.Full()
}

func (s *Scheduler) nextFromPiece(piece uint32) (chunk.Block, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.have.Has(piece) {
		return chunk.Block{}, false
	}
	for i, b := range s.queue {
		if b.Piece != piece {
			continue
		}
		if s.credit < b.Length {
			return chunk.Block{}, false
		}
		s.queue = append(s.queue[:i], s.queue[i+1:]...)
		s.claimed[piece] = struct{}{}
		s.credit -= b.Length
		return b, true
	}
	return chunk.Block{}, false
}

func (s *Scheduler) releasePiece(piece uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.claimed, piece)
	s.cond.Broadcast()
}

func (s *Scheduler) hasPiece(piece uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.have.Has(piece)
}

func (s *Scheduler) requeueRequest(piece, offset, length uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.catalog[blockKey{piece, offset, length}]
	if !ok {
		return
	}
	s.queue = append([]chunk.Block{b}, s.queue...)
	s.credit = addCreditCapped(s.credit, b.Length)
	s.cond.Broadcast()
}

func (s *Scheduler) requeueMissing(piece uint32, blocks []chunk.Block) {
	s.mu.Lock()
	defer s.mu.Unlock()
	queued := make(map[blockKey]bool)
	for _, b := range s.queue {
		if b.Piece == piece {
			queued[blockKey{b.Piece, b.Offset, b.Length}] = true
		}
	}
	var head []chunk.Block
	for _, b := range blocks {
		key := blockKey{b.Piece, b.Offset, b.Length}
		if queued[key] {
			continue
		}
		head = append(head, b)
		s.credit = addCreditCapped(s.credit, b.Length)
	}
	if len(head) > 0 {
		delete(s.claimed, piece)
		s.queue = append(head, s.queue...)
	}
	s.cond.Broadcast()
}

func (s *Scheduler) broadcast() {
	s.cond.Broadcast()
}

func (s *Scheduler) wait(stop <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hasRunnableLocked() || s.have.Full() {
		return
	}
	select {
	case <-stop:
		return
	default:
	}
	// Single wait so the caller can observe a dead conn (w.closed) after
	// broadcast. Periodic wake so a cancelled ctx cannot miss cond.Broadcast.
	timeout := time.AfterFunc(50*time.Millisecond, func() { s.cond.Broadcast() })
	s.cond.Wait()
	timeout.Stop()
}

// waitPieces blocks until a have/fatal broadcast or stop, so waitHave can
// re-check specific pieces without requiring a full bitfield.
func (s *Scheduler) waitPieces(stop <-chan struct{}, pieces []uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := true
	for _, p := range pieces {
		if !s.have.Has(p) {
			all = false
			break
		}
	}
	if all {
		return
	}
	select {
	case <-stop:
		return
	default:
	}
	timeout := time.AfterFunc(50*time.Millisecond, func() { s.cond.Broadcast() })
	s.cond.Wait()
	timeout.Stop()
}

func (s *Scheduler) hasRunnableLocked() bool {
	for _, b := range s.queue {
		if s.have.Has(b.Piece) {
			continue
		}
		if _, taken := s.claimed[b.Piece]; taken {
			continue
		}
		if s.credit >= b.Length {
			return true
		}
	}
	return false
}

func addCreditCapped(cur, n uint32) uint32 {
	sum := uint64(cur) + uint64(n)
	if sum > uint64(maxOutstandingCredit) {
		return maxOutstandingCredit
	}
	return uint32(sum)
}
