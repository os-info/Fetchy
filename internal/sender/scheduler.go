package sender

import (
	"sync"
	"time"

	"github.com/os-info/Fetchy/internal/chunk"
	"github.com/os-info/Fetchy/internal/state"
)

// maxOutstandingCredit caps the credit the sender will hold. It matches the
// receiver's largest join grant (256 MiB). Older receivers grant at most
// 64 MiB, so with them the sender never reaches this cap.
const maxOutstandingCredit uint32 = 256 << 20

type blockKey struct {
	piece, offset, length uint32
}

// Scheduler walks missing blocks in file order and meters them by receiver credit.
//
// Credit reservation: receiver credit comes back only when a whole piece is
// verified, so pieces that are each partly sent can starve one another until
// the piece deadline. With the send window several pieces are queued at once,
// so a piece is started (its first block handed out) only when the credit
// covers the unsent bytes of every started piece plus this one. When nothing
// is started the first piece may always start (the old behaviour).
type Scheduler struct {
	mu         sync.Mutex
	cond       *sync.Cond
	have       *state.Bitfield
	pieceCount int
	credit     uint32
	queue      []chunk.Block
	catalog    map[blockKey]chunk.Block
	claimed    map[uint32]struct{}
	qbytes     map[uint32]int64 // queued (unsent) bytes per piece
	started    map[uint32]bool  // pieces with at least one block handed out
	need       int64            // sum of qbytes over started pieces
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
		qbytes:     make(map[uint32]int64),
		started:    make(map[uint32]bool),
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
		s.qaddLocked(b)
	}
	s.cond.Broadcast()
}

func (s *Scheduler) qaddLocked(b chunk.Block) {
	s.qbytes[b.Piece] += int64(b.Length)
	if s.started[b.Piece] {
		s.need += int64(b.Length)
	}
}

func (s *Scheduler) qsubLocked(b chunk.Block) {
	if n := s.qbytes[b.Piece] - int64(b.Length); n > 0 {
		s.qbytes[b.Piece] = n
	} else {
		delete(s.qbytes, b.Piece)
	}
	if s.started[b.Piece] {
		s.need -= int64(b.Length)
	}
}

func (s *Scheduler) startLocked(piece uint32) {
	if !s.started[piece] {
		s.started[piece] = true
		s.need += s.qbytes[piece]
	}
}

func (s *Scheduler) unstartLocked(piece uint32) {
	if s.started[piece] {
		delete(s.started, piece)
		s.need -= s.qbytes[piece]
	}
}

// removeAtLocked drops queue[i] and keeps the byte accounting.
func (s *Scheduler) removeAtLocked(i int) chunk.Block {
	b := s.queue[i]
	s.queue = append(s.queue[:i], s.queue[i+1:]...)
	s.qsubLocked(b)
	return b
}

// pushFrontLocked puts blocks at the head of the queue.
func (s *Scheduler) pushFrontLocked(bs ...chunk.Block) {
	s.queue = append(append([]chunk.Block(nil), bs...), s.queue...)
	for _, b := range bs {
		s.qaddLocked(b)
	}
}

// pickLocked finds the next runnable block; with take it removes it from
// the queue, claims its piece and spends credit.
func (s *Scheduler) pickLocked(take bool) (chunk.Block, bool) {
	for i := 0; i < len(s.queue); i++ {
		b := s.queue[i]
		if s.have.Has(b.Piece) {
			if take {
				s.removeAtLocked(i)
				i--
			}
			continue
		}
		if _, taken := s.claimed[b.Piece]; taken {
			continue
		}
		if !s.started[b.Piece] && len(s.started) > 0 &&
			int64(s.credit) < s.need+s.qbytes[b.Piece] {
			continue // starting this piece could starve a started one
		}
		if s.credit < b.Length {
			return chunk.Block{}, false
		}
		if take {
			s.removeAtLocked(i)
			s.claimed[b.Piece] = struct{}{}
			s.startLocked(b.Piece)
			s.credit -= b.Length
		}
		return b, true
	}
	return chunk.Block{}, false
}

// Next returns the next missing block with enough credit. false if none can be sent now.
func (s *Scheduler) Next() (chunk.Block, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pickLocked(true)
}

// Requeue puts a dropped or requested block back at the front of the queue.
func (s *Scheduler) Requeue(b chunk.Block) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.catalog[blockKey{b.Piece, b.Offset, b.Length}] = b
	delete(s.claimed, b.Piece)
	s.pushFrontLocked(b)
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
	s.unstartLocked(piece)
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
	s.unstartLocked(piece)
	kept := s.queue[:0]
	for _, b := range s.queue {
		if b.Piece != piece {
			kept = append(kept, b)
		}
	}
	s.queue = kept
	delete(s.qbytes, piece)
}

// AddCredit increases send budget, capped at maxOutstandingCredit.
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
		s.removeAtLocked(i)
		s.claimed[piece] = struct{}{}
		s.startLocked(piece)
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
	s.pushFrontLocked(b)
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
		s.pushFrontLocked(head...)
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
	_, ok := s.pickLocked(false)
	return ok
}

// idleReason says why Next has nothing for a writer (trace only): 1 when a
// queued, unclaimed block waits for credit, 0 when nothing is runnable.
func (s *Scheduler) idleReason() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.queue {
		if s.have.Has(b.Piece) {
			continue
		}
		if _, taken := s.claimed[b.Piece]; taken {
			continue
		}
		if s.credit < b.Length {
			return 1
		}
		if !s.started[b.Piece] && len(s.started) > 0 && int64(s.credit) < s.need+s.qbytes[b.Piece] {
			return 1
		}
	}
	return 0
}

func addCreditCapped(cur, n uint32) uint32 {
	sum := uint64(cur) + uint64(n)
	if sum > uint64(maxOutstandingCredit) {
		return maxOutstandingCredit
	}
	return uint32(sum)
}
