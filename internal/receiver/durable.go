package receiver

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/state"
)

// Batch limits for making verified pieces durable. A piece is verified and
// acknowledged (have + credit) at once; its claim in the resume journal
// waits for the next batch: fdatasync every written destination file, then
// append the batch's journal records and fdatasync the journal. Variables so
// tests can shrink them.
var (
	commitBytes    int64 = 64 << 20    // flush once this many verified bytes wait
	commitInterval       = time.Second // ...or this often
	commitMaxBytes int64 = 256 << 20   // verified-but-not-durable cap: handleHash waits beyond it
)

var errCommitterClosed = errors.New("resume journal closed")

// pieceCommitter makes verified pieces durable in batches and records them
// in the resume journal, data first. Memory is bounded: at most
// commitMaxBytes of verified pieces wait for a batch, so the records waiting
// are at most commitMaxBytes / piece size.
type pieceCommitter struct {
	w     *ChunkWriter
	j     *state.Journal
	onErr func(error)

	flushMu sync.Mutex // one batch at a time, in order

	mu       sync.Mutex
	cond     *sync.Cond
	pending  []state.JournalRecord
	pendBy   int64 // bytes of pending pieces
	flightBy int64 // bytes of the batch being flushed
	err      error
	closed   bool
	durable  int // records made durable (tests, status)
	batches  int

	kick    chan struct{}
	stop    chan struct{}
	stopped chan struct{}
}

func newPieceCommitter(w *ChunkWriter, j *state.Journal, onErr func(error)) *pieceCommitter {
	c := &pieceCommitter{
		w:       w,
		j:       j,
		onErr:   onErr,
		kick:    make(chan struct{}, 1),
		stop:    make(chan struct{}),
		stopped: make(chan struct{}),
	}
	c.cond = sync.NewCond(&c.mu)
	go c.loop()
	return c
}

func (c *pieceCommitter) loop() {
	defer close(c.stopped)
	t := time.NewTicker(commitInterval)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-c.kick:
		case <-t.C:
		}
		if err := c.flush(); err != nil && !errors.Is(err, errCommitterClosed) {
			if c.onErr != nil {
				c.onErr(err)
			}
			return
		}
	}
}

// add queues a verified piece. Its data must already be written through w.
// It blocks only while commitMaxBytes of pieces are waiting for a batch.
func (c *pieceCommitter) add(rec state.JournalRecord, pieceLen int64) error {
	c.mu.Lock()
	for c.err == nil && !c.closed && c.pendBy+c.flightBy >= commitMaxBytes {
		c.kickLocked()
		c.cond.Wait()
	}
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return err
	}
	if c.closed {
		c.mu.Unlock()
		return errCommitterClosed
	}
	c.pending = append(c.pending, rec)
	c.pendBy += pieceLen
	if c.pendBy >= commitBytes {
		c.kickLocked()
	}
	c.mu.Unlock()
	return nil
}

func (c *pieceCommitter) kickLocked() {
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

// flush makes every piece queued before the call durable and journaled.
// Order: data fdatasync, then journal append, then journal fdatasync. A
// failure is sticky: no later record can be written on a file whose earlier
// sync failed (the kernel may have dropped those pages).
func (c *pieceCommitter) flush() error {
	c.flushMu.Lock()
	defer c.flushMu.Unlock()
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return err
	}
	batch := c.pending
	c.pending = nil
	c.flightBy, c.pendBy = c.pendBy, 0
	c.mu.Unlock()
	if len(batch) == 0 {
		c.mu.Lock()
		c.flightBy = 0
		c.mu.Unlock()
		return nil
	}
	var err error
	if c.w != nil {
		err = c.w.SyncDirty()
	}
	if err == nil {
		err = c.j.Append(batch)
	}
	if err == nil {
		err = c.j.Sync()
	}
	c.mu.Lock()
	c.flightBy = 0
	if err != nil {
		c.err = fmt.Errorf("resume state not saved (%d verified pieces will be checked again on resume): %w", len(batch), err)
		err = c.err
	} else {
		c.durable += len(batch)
		c.batches++
	}
	c.cond.Broadcast()
	c.mu.Unlock()
	if err == nil {
		// Still under flushMu, so no append races the rewrite. A failed
		// compaction leaves the journal as it was; if it broke the handle,
		// the next append fails and ends the session as usual.
		if _, cerr := c.j.MaybeCompact(); cerr != nil {
			fmt.Fprintf(os.Stderr, "fetchy: warning: %v (resume journal kept uncompacted)\n", cerr)
		}
	}
	return err
}

// close flushes what is queued, stops the batch loop and releases the
// journal. Pieces added afterwards are refused.
func (c *pieceCommitter) close() error {
	select {
	case <-c.stop:
	default:
		close(c.stop)
	}
	<-c.stopped
	err := c.flush()
	c.mu.Lock()
	c.closed = true
	c.cond.Broadcast()
	c.mu.Unlock()
	if cerr := c.j.Close(); err == nil {
		err = cerr
	}
	return err
}

// openResume loads the receiver's durable have-map from the resume journal,
// filling hashes for the pieces it claims. Without a journal it migrates the
// older bitfield, sidecar and piece-hash files once (the same restore as
// before, including its re-check of pieces past the sidecar's synced
// prefix) and writes their pieces as the journal's first records. After
// that the older files are only read by older Fetchy versions; they are
// left in place, never updated.
// flushLiveJournals commits the pending journal batch of every live session
// for the same transfer and destination. A redial that lands inside the
// journal commit interval opens a new session while the old one still holds
// pieces it confirmed to the sender but has not journaled yet. The new
// session replays the journal file, so without this it would not have them
// and the sender would resend them (the content stays correct either way).
func (r *Receiver) flushLiveJournals(m *manifest.Manifest, outDir string) {
	key := state.ResumeKey(m)
	r.sessMu.Lock()
	var live []*v2Session
	for _, s := range r.sessions {
		if s.m != nil && s.outDir == outDir && state.ResumeKey(s.m) == key {
			live = append(live, s)
		}
	}
	r.sessMu.Unlock()
	for _, s := range live {
		// A failed flush surfaces through that session's own committer.
		_ = s.flushResume()
	}
}

func (r *Receiver) openResume(store *state.Store, m *manifest.Manifest, hashes [][32]byte, outDir string) (*state.Journal, *state.Bitfield, error) {
	r.flushLiveJournals(m, outDir)
	dir := filepath.Dir(store.JournalPath())
	have := state.NewBitfield(m.TotalPieces)
	j, rep, err := state.OpenJournal(dir, store.ID(), m.TotalPieces, m.PieceSize, have, hashes)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to open resume journal: %w", err)
	}
	if j != nil {
		if rep.TornBytes > 0 {
			r.status(fmt.Sprintf("resume journal: kept %d pieces, ignored %d bytes of torn or damaged tail", rep.Records, rep.TornBytes))
		}
		return j, have, nil
	}
	if rep.BadHeader {
		r.status("resume journal: unusable header, set aside as .journal.bad; reading older resume state")
		for i := range hashes {
			hashes[i] = [32]byte{}
		}
	}

	if _, err := store.LoadHashes(hashes); err != nil {
		fmt.Fprintf(os.Stderr, "fetchy: warning: failed to load piece hashes: %v\n", err)
	}
	have, _, err = r.restoreHave(store, m, hashes, outDir)
	if err != nil {
		return nil, nil, err
	}
	var seed []state.JournalRecord
	var zero [32]byte
	for i := 0; i < m.TotalPieces; i++ {
		if !have.Has(uint32(i)) {
			hashes[i] = zero // a hash without a have-bit claims nothing
			continue
		}
		rec := state.JournalRecord{Type: state.RecordPiece, Piece: uint32(i), Sum: hashes[i]}
		if hashes[i] == zero {
			rec.Type = state.RecordPieceNoHash
		}
		seed = append(seed, rec)
	}
	j, err = state.CreateJournal(dir, store.ID(), m.TotalPieces, m.PieceSize, seed)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create resume journal: %w", err)
	}
	if len(seed) > 0 {
		r.status(fmt.Sprintf("resume state: moved %d pieces from the older bitfield to the resume journal", len(seed)))
	}
	return j, have, nil
}

func (r *Receiver) status(msg string) {
	if r != nil && r.config.OnStatus != nil {
		r.config.OnStatus(msg)
	}
}
