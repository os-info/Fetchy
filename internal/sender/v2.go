package sender

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/os-info/Fetchy/internal/chunk"
	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/i18n"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/pathfind"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/state"
	"github.com/os-info/Fetchy/internal/transport"
)

func clampConnections(n int) int {
	if n <= 0 {
		return 4
	}
	if n > 16 {
		return 16
	}
	return n
}

func handshakeSizes(cfg Config, m *manifest.Manifest) (piece, block uint32) {
	if m != nil && m.PieceSize > 0 {
		piece = uint32(m.PieceSize)
	} else if cfg.PieceSize > 0 {
		piece = uint32(cfg.PieceSize)
	}
	if m != nil && m.BlockSize > 0 {
		block = uint32(m.BlockSize)
	} else if cfg.BlockSize > 0 {
		block = uint32(cfg.BlockSize)
	}
	return piece, block
}

func applyV2Sizes(m *manifest.Manifest, pieceSize, blockSize int64) {
	if m.PieceSize <= 0 {
		m.PieceSize = pieceSize
	}
	if m.BlockSize <= 0 {
		m.BlockSize = blockSize
	}
	total := 0
	for i := range m.Files {
		if m.Files[i].IsDir {
			m.Files[i].PieceCount = 0
		} else {
			m.Files[i].PieceCount = manifest.PieceCountFor(m.Files[i].Size, m.PieceSize)
		}
		total += m.Files[i].PieceCount
	}
	m.TotalPieces = total
}

func writeFrame(fc transport.Framer, typ protocol.FrameType, payload []byte) error {
	inner, err := protocol.EncodeFrame(protocol.Frame{Type: typ, Payload: payload})
	if err != nil {
		return err
	}
	return fc.WriteMessage(inner)
}

func readFrame(fc transport.Framer) (protocol.Frame, error) {
	data, err := fc.ReadMessageWithLimit(transport.MaxV2FrameSize)
	if err != nil {
		return protocol.Frame{}, err
	}
	return protocol.DecodeFrame(data)
}

func (s *Sender) dataConns() int {
	n := clampConnections(s.config.Connections)
	if s.maxConns > 0 && int(s.maxConns) < n {
		return int(s.maxConns)
	}
	return n
}

func (s *Sender) startV2Xfer(ctx context.Context, m *manifest.Manifest) (*v2xfer, func(), error) {
	if s.session == nil {
		return nil, nil, ErrNotConnected
	}

	var conns []transport.Framer
	var have *state.Bitfield
	var hint *state.Bitfield // P3 probe hint; nil ⇒ probe every piece
	var credit uint32

	if len(s.injectedConns) > 0 {
		conns = append(conns, s.injectedConns...)
		have = state.NewBitfield(m.TotalPieces)
		hint = s.injectedHint
		credit = 4 << 20
		s.lastCredit = credit
	} else {
		if s.conn == nil {
			return nil, nil, ErrNotConnected
		}
		sid := protocol.SessionIDBytes(s.session.ID)
		fc0 := transport.Framer(s.conn)
		// Only the first join asks for the probe hint (P3); extra data
		// connections join as plain senders.
		role := protocol.JoinRoleSender
		if !s.config.NoProbeHint {
			role |= protocol.JoinCapProbeHint
		}
		if err := writeFrame(fc0, protocol.FrameJoin, protocol.EncodeJoin(sid, role)); err != nil {
			return nil, nil, fmt.Errorf("failed to send join: %w", err)
		}
		wait := bitfieldWait(m.TotalSize)
		if s.config.OnStatus != nil {
			s.config.OnStatus(i18n.T(i18n.KJoinWait, m.TotalPieces, wait.Round(time.Second)))
		}
		stopTick := startWaitTicker(s.config.OnWaitTick, i18n.T(i18n.KWaitBitfield), wait)
		var err error
		have, credit, hint, err = s.readJoinReply(ctx, fc0, m.TotalPieces, wait)
		stopTick()
		if err != nil {
			return nil, nil, err
		}
		if s.config.OnStatus != nil {
			s.config.OnStatus(i18n.T(i18n.KBitfieldHave, have.Count(), m.TotalPieces, credit))
		}

		conns = []transport.Framer{fc0}
		s.lastCredit = credit
		want := s.dataConns()
		if s.httpsCli != nil && s.pfSel.Proto == pathfind.ProtoHTTPS && s.pfSel.Port == 0 && !s.httpsCli.HTTP2() {
			want = 1
		}
		for i := 1; i < want; i++ {
			c, err := s.dialData(ctx)
			if err != nil {
				continue
			}
			fc := c
			if err := writeFrame(fc, protocol.FrameJoin, protocol.EncodeJoin(sid, protocol.JoinRoleSender)); err != nil {
				c.Close()
				continue
			}
			if _, _, err := s.readBitfieldAndCredit(ctx, fc, m.TotalPieces, wait); err != nil {
				c.Close()
				continue
			}
			conns = append(conns, fc)
		}
	}

	s.workersMu.Lock()
	s.workers = conns
	s.workersMu.Unlock()

	xfer := &v2xfer{
		s:          s,
		sched:      NewScheduler(have, m.TotalPieces, credit),
		m:          m,
		conns:      conns,
		feat:       s.features,
		pieces:     make(map[uint32]*pieceSend),
		live:       len(conns),
		counted:    make(map[uint32]map[blockKey]struct{}),
		ctx:        ctx,
		finalCh:    make(chan protocol.FinalVerify, 1),
		trace:      openSendTrace(),
		initCredit: credit,
		hint:       hint,
		// With the final-verify feature the read loops keep reading after
		// the last have, so the receiver's answer to complete is seen.
		awaitFinal: s.finalVerify && len(s.injectedConns) == 0,
	}
	if n := have.Count(); n > 0 {
		s.event("resume", map[string]any{"have_pieces": n, "total_pieces": m.TotalPieces, "connections": len(conns)})
	}
	xfer.seedProgress()

	for i, fc := range conns {
		w := newConnWatch(xfer, fc)
		w.id = i
		xfer.mu.Lock()
		if xfer.watches == nil {
			xfer.watches = make(map[transport.Framer]*connWatch)
		}
		xfer.watches[fc] = w
		xfer.mu.Unlock()
		go w.loop(ctx)
		go func(fc transport.Framer, w *connWatch) {
			xfer.writeLoop(ctx, fc, w)
			xfer.writerExit()
		}(fc, w)
		go xfer.readLoop(ctx, fc, w)
	}
	go xfer.hashRetryLoop(ctx)

	cleanup := func() {
		xfer.trace.close()
		for i := 1; i < len(conns); i++ {
			_ = conns[i].Close()
		}
		s.workersMu.Lock()
		s.workers = nil
		s.workersMu.Unlock()
	}
	return xfer, cleanup, nil
}

func (x *v2xfer) finish() error {
	if !x.sched.Done() {
		if err := x.fatalErr(); err != nil {
			return err
		}
		return fmt.Errorf("not all pieces acknowledged")
	}
	// Every piece is acknowledged, so a failure to write the digests or
	// complete means the data connections died after the last have, not that
	// the transfer failed. Report it as path loss: Send redials the same
	// session (or the next pathfind candidate), reads the full bitfield and
	// sends digests and complete again. The receiver keeps a session that
	// has every piece open for that redial.
	// Digests and complete go out on one connection, in that order: the
	// receiver reads each connection in order, so the digests are stored
	// before complete is handled. On two connections they could race, and
	// complete could find a digest missing.
	fc, err := x.writeDigestsAndComplete()
	if err != nil {
		x.signalPathFailed()
		return fmt.Errorf("%w: %w", ErrPathFailed, err)
	}
	x.s.completeSent = true
	x.mu.Lock()
	nd := len(x.digests)
	x.mu.Unlock()
	x.s.event("complete_sent", map[string]any{"digests": nd, "final_verify_requested": x.awaitFinal})
	if !x.awaitFinal {
		x.noteUnconfirmed("the receiver does not support the end-to-end final verify (older Fetchy); the transfer is NOT confirmed end to end")
		x.lingerClose(fc)
		return nil
	}
	return x.awaitFinalVerify(fc)
}

// lingerClose waits, up to 2 s, for the receiver to close fc after complete
// (the read loop keeps draining it meanwhile). An older receiver gives no
// answer to complete, and closing at once could reset the connection before
// it has read the digests and complete.
func (x *v2xfer) lingerClose(fc transport.Framer) {
	w := x.watchOf(fc)
	if w == nil {
		return
	}
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end) && !w.closed.Load(); {
		time.Sleep(5 * time.Millisecond)
	}
}

func (x *v2xfer) countBlock(piece, offset, length uint32) bool {
	if length == 0 {
		return false
	}
	x.mu.Lock()
	if x.counted == nil {
		x.counted = make(map[uint32]map[blockKey]struct{})
	}
	m := x.counted[piece]
	if m == nil {
		m = make(map[blockKey]struct{})
		x.counted[piece] = m
	}
	k := blockKey{piece, offset, length}
	if _, ok := m[k]; ok {
		x.mu.Unlock()
		return false
	}
	m[k] = struct{}{}
	x.mu.Unlock()
	x.sent.Add(int64(length))
	return true
}

func (x *v2xfer) haveBytes() int64 {
	if x.m == nil || x.sched == nil {
		return 0
	}
	var n int64
	for i := 0; i < x.sched.pieceCount; i++ {
		if !x.sched.hasPiece(uint32(i)) {
			continue
		}
		_, _, length, ok := x.m.PieceSpan(uint32(i))
		if ok {
			n += length
		}
	}
	return n
}

func (x *v2xfer) bumpToHaveBytes() {
	n := x.haveTotal.Load()
	for {
		old := x.sent.Load()
		if n <= old {
			break
		}
		if x.sent.CompareAndSwap(old, n) {
			break
		}
	}
	x.emitProgress()
}

func (x *v2xfer) seedProgress() {
	n := x.haveBytes()
	x.haveTotal.Store(n)
	if n > 0 {
		x.sent.Store(n)
	}
	x.emitProgress()
}

func (x *v2xfer) emitProgress() {
	if x.s == nil || x.s.config.OnProgress == nil || x.m == nil {
		return
	}
	n := x.sent.Load()
	if x.m.TotalSize > 0 && n > x.m.TotalSize {
		n = x.m.TotalSize
	}
	name, _ := x.curFile.Load().(string)
	x.s.config.OnProgress(n, x.m.TotalSize, name)
}

func (x *v2xfer) noteDigest(d hash.FileDigest) {
	x.mu.Lock()
	x.digests = append(x.digests, d)
	x.mu.Unlock()
	if x.s.config.OnDigest != nil && !d.DestOnly {
		x.s.config.OnDigest(d)
	}
}

// writeDigestsAndComplete sends every source digest and then complete on the
// first live connection that takes them all, and returns that connection. A
// connection that fails part way is skipped and the next one gets the digests
// again (the receiver keeps the last digest per path).
func (x *v2xfer) writeDigestsAndComplete() (transport.Framer, error) {
	x.mu.Lock()
	ds := append([]hash.FileDigest(nil), x.digests...)
	x.mu.Unlock()
	val := protocol.CompleteOK
	if x.awaitFinal {
		val = protocol.CompleteWantVerify
	}
	var last error
	for _, fc := range x.conns {
		if fc == nil {
			continue
		}
		if w := x.watchOf(fc); w != nil && w.closed.Load() {
			continue
		}
		if err := x.writeDigestsOn(fc, ds); err != nil {
			if errors.Is(err, errEncodeDigest) {
				return nil, err
			}
			last = fmt.Errorf("failed to send digest: %w", err)
			continue
		}
		_ = fc.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if err := writeFrame(fc, protocol.FrameComplete, protocol.EncodeComplete(val)); err != nil {
			last = fmt.Errorf("failed to send complete: %w", err)
			continue
		}
		return fc, nil
	}
	if last == nil {
		return nil, fmt.Errorf("no data connections")
	}
	return nil, last
}

var errEncodeDigest = errors.New("encode digest")

func (x *v2xfer) writeDigestsOn(fc transport.Framer, ds []hash.FileDigest) error {
	for _, d := range ds {
		payload, err := protocol.EncodeDigest(d)
		if err != nil {
			return fmt.Errorf("%w: %w", errEncodeDigest, err)
		}
		_ = fc.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if err := writeFrame(fc, protocol.FrameDigest, payload); err != nil {
			return err
		}
	}
	return nil
}

func (x *v2xfer) forgetPiece(p uint32) {
	x.mu.Lock()
	delete(x.pieces, p)
	delete(x.counted, p)
	x.mu.Unlock()
	x.sched.forgetPiece(p)
}

// sendPiecesFromReader streams r through the send window (sendwindow.go).
func (s *Sender) sendPiecesFromReader(ctx context.Context, m *manifest.Manifest, r io.Reader) error {
	xfer, cleanup, err := s.startV2Xfer(ctx, m)
	if err != nil {
		return err
	}
	defer cleanup()

	if len(m.Files) == 0 {
		return xfer.finish()
	}
	fileMeta := m.Files[0]
	if fileMeta.Size == 0 || fileMeta.PieceCount == 0 {
		return xfer.finish()
	}

	base, ok := m.GlobalPiece(0, 0)
	if !ok {
		return fmt.Errorf("no global piece for file %s", fileMeta.Path)
	}
	if err := xfer.streamReader(ctx, r, fileMeta.Size, m.PieceSize, m.BlockSize, base, fileMeta.Path); err != nil {
		return err
	}
	if err := xfer.drain(ctx); err != nil {
		return err
	}
	return xfer.finish()
}

// sendPieces fans blocks across N connections using the scheduler. Files
// share one byte-bounded send window (sendwindow.go), so a multi-TiB path
// never holds every Block.Data in RAM and a tree of small files does not
// pay a round trip per file.
func (s *Sender) sendPieces(ctx context.Context, m *manifest.Manifest, basePath string) error {
	s.pruneSourceStateOnce() // best effort, before any state of this send is written
	xfer, cleanup, err := s.startV2Xfer(ctx, m)
	if err != nil {
		return err
	}
	defer cleanup()

	var done []*srcIdent
	for fileIdx, fileMeta := range m.Files {
		if fileMeta.IsDir {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := xfer.fatalErr(); err != nil {
			return err
		}

		base, ok := m.GlobalPiece(fileIdx, 0)
		if !ok {
			if fileMeta.Size == 0 {
				continue
			}
			return fmt.Errorf("no global piece for file %s", fileMeta.Path)
		}

		srcPath := filepath.Join(basePath, fileMeta.Path)
		f, err := openSource(srcPath)
		if err != nil {
			return fmt.Errorf("failed to open %s: %w", fileMeta.Path, err)
		}
		xfer.src = nil
		if len(s.config.DigestAlgos) > 0 {
			xfer.src = s.fileSourceIdent(srcPath, m.PieceSize)
			if xfer.src != nil {
				done = append(done, xfer.src)
			}
		}
		err = xfer.streamReader(ctx, f, fileMeta.Size, m.PieceSize, m.BlockSize, base, fileMeta.Path)
		f.Close()
		if err != nil {
			return err
		}
	}

	if err := xfer.drain(ctx); err != nil {
		return err
	}
	if err := xfer.finish(); err != nil {
		return err
	}
	// The receiver has every piece and the digests: the saved source hash
	// states are no longer needed.
	for _, id := range done {
		s.forgetSourceState(id)
	}
	return nil
}

// openSource opens a source file; tests wrap it to count reads.
var openSource = func(path string) (io.ReadSeekCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	hash.AdviseSequential(f) // read once, start to end
	return f, nil
}

// streamReader reads r one block at a time into the send window: a piece is
// read only when its bytes fit (waitWindow), its probe is asynchronous
// (admit), and acknowledged pieces are forgotten so Block.Data can be GC'd.
// It returns once the file is read; drain waits for the last haves.
//
// Seekable sources skip the contiguous have-prefix. With --digest the
// whole-file hash continues from the saved source hash state (srcstate.go),
// so the skipped prefix is not read again: the read starts at the prefix, or
// at the end of the hashed region if that is earlier.
func (x *v2xfer) streamReader(ctx context.Context, r io.Reader, size, pieceSize, blockSize int64, base uint32, name string) error {
	x.curFile.Store(name)
	if size == 0 {
		return nil
	}
	var sh *srcHash
	if len(x.s.config.DigestAlgos) > 0 {
		id := x.src
		if id == nil {
			id = memSourceIdent(name)
		}
		var err error
		if sh, err = x.s.openSrcHash(id, size, pieceSize); err != nil {
			return err
		}
		defer sh.close()
		if x.s.config.OnStatus != nil {
			if sh.restored > 0 {
				x.s.config.OnStatus(i18n.T(i18n.KResumeHashCont, name, fmt.Sprintf("%.1f GB", float64(sh.restored)/gib)))
			} else {
				x.s.config.OnStatus(i18n.T(i18n.KHashSource, name, strings.Join(x.s.config.DigestAlgos, ", ")))
			}
		}
	}
	skip := x.prefixHaveBytes(base)
	startOff := int64(0)
	if skip > 0 {
		if sk, ok := r.(io.Seeker); ok {
			startOff = skip
			if sh != nil && sh.h.Bytes() < skip {
				// Hash state ends before the prefix: read (do not send)
				// only the gap. Without any state that is the prefix,
				// once; the state saved meanwhile covers the next resume.
				startOff = sh.h.Bytes()
				if gap := skip - startOff; gap >= 64<<20 && x.s.config.OnStatus != nil {
					x.s.config.OnStatus(i18n.T(i18n.KResumeHashGap, name, fmt.Sprintf("%.1f GB", float64(gap)/gib)))
				}
			}
			if _, err := sk.Seek(startOff, io.SeekStart); err != nil {
				return fmt.Errorf("resume seek: %w", err)
			}
		} else {
			skip = 0
		}
	}
	br := chunk.NewBlockReaderAt(r, size, pieceSize, blockSize, base, startOff)
	scan := x.newResumeScan(x.prefixHaveBytes(base))
	if startOff > 0 {
		scan.note(startOff)
		if startOff >= skip {
			scan.finish()
		}
	}
	defer scan.finish()
	endPiece := base + uint32((size+pieceSize-1)/pieceSize)
	onReap := func(p uint32, matched bool) {
		if p < base || p >= endPiece {
			return // an earlier file's piece
		}
		if matched {
			if _, _, length, ok := x.m.PieceSpan(p); ok {
				scan.note(length)
			}
		} else {
			scan.finish()
		}
	}
	// Hashing runs beside the reads (blockhash.go). Deferred after
	// sh.close, so it runs first: the stages stop before the state is saved.
	bh := newBlockHasher(sh)
	defer bh.close()
	var cur []chunk.Block
	pos := startOff
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := x.fatalErr(); err != nil {
			return err
		}
		if len(cur) == 0 {
			next := pieceSize - pos%pieceSize
			if rem := size - pos; rem < next {
				next = rem
			}
			if next > 0 {
				if err := x.waitWindow(ctx, next, onReap); err != nil {
					return err
				}
			}
		}

		blk, err := br.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("failed to read block: %w", err)
		}
		pos += int64(len(blk.Data))
		pieceStart := int64(blk.Piece-base) * pieceSize
		bh.add(pieceStart+int64(blk.Offset), blk.Data)
		cur = append(cur, blk)
		if blk.LastInPiece {
			sum, err := bh.seal()
			if err != nil {
				return err
			}
			x.track(cur, sum)
			x.recordTracked()
			x.trace.ev("read", blk.Piece, int64(blk.Offset)+int64(len(blk.Data)), 0)
			if sh != nil {
				end := pieceStart + int64(blk.Offset) + int64(len(blk.Data))
				if err := sh.piece(int64(blk.Piece-base), pieceStart, end, x.pieceHash(blk.Piece)); err != nil {
					x.setFatal(err)
					return err
				}
			}
			switch x.admit(blk.Piece) {
			case admitHave:
				if _, _, length, ok := x.m.PieceSpan(blk.Piece); ok {
					scan.note(length)
				}
			case admitQueued:
				scan.finish()
			case admitProbing:
				// Resolved later: onReap notes it, or a reject queues it.
			}
			cur = nil
		}
	}
	if sh != nil {
		if d, ok := sh.finish(name, size); ok {
			x.noteDigest(d)
		} else {
			x.noteDestOnlyDigest(name)
		}
	}
	return nil
}

func (x *v2xfer) pieceHash(p uint32) [32]byte {
	x.mu.Lock()
	defer x.mu.Unlock()
	if ps := x.pieces[p]; ps != nil {
		return ps.hash
	}
	return [32]byte{}
}

func (x *v2xfer) noteDestOnlyDigest(name string) {
	if x.s == nil || len(x.s.config.DigestAlgos) == 0 {
		return
	}
	algos := make(map[string]string, len(x.s.config.DigestAlgos))
	for _, a := range x.s.config.DigestAlgos {
		algos[a] = ""
	}
	x.noteDigest(hash.FileDigest{Path: name, Algos: algos, DestOnly: true})
}

// startWaitTicker emits an in-place heartbeat every 2s while a blocking
// handshake read is outstanding, so a long receiver-side verify never
// looks like a hung terminal. The returned stop is safe to call twice.
func startWaitTicker(tick func(msg string), what string, limit time.Duration) func() {
	if tick == nil {
		return func() {}
	}
	done := make(chan struct{})
	start := time.Now()
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				tick(i18n.T(i18n.KWaitTick,
					what, time.Since(start).Round(time.Second), limit.Round(time.Second)))
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(done) }) }
}

// bitfieldWait sizes the first-frame deadline to the receiver's resume
// work: on a rejoin it re-reads and hashes existing destination bytes
// before it can send the bitfield. Budget 500 MB/s, floor 30s, cap 2h.
func bitfieldWait(totalBytes int64) time.Duration {
	d := 30*time.Second + time.Duration(totalBytes/(500<<20))*time.Second
	if d > 2*time.Hour {
		return 2 * time.Hour
	}
	return d
}

// readJoinReply reads the answer to a join that asked for the probe hint:
// a newer receiver sends FrameProbeHint first, an older one the bitfield.
// hint is nil when the receiver sent none or had no information.
func (s *Sender) readJoinReply(ctx context.Context, fc transport.Framer, pieceCount int, wait time.Duration) (*state.Bitfield, uint32, *state.Bitfield, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, nil, err
	}
	_ = fc.SetReadDeadline(time.Now().Add(wait))
	first, err := readFrame(fc)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("failed to read bitfield: %w", err)
	}
	var hint *state.Bitfield
	if first.Type == protocol.FrameProbeHint {
		flags, bits, err := protocol.DecodeProbeHint(first.Payload, pieceCount)
		if err != nil {
			return nil, 0, nil, fmt.Errorf("invalid probe hint: %w", err)
		}
		if flags&protocol.ProbeHintExact != 0 {
			if hint, err = state.ParseBitfield(pieceCount, bits); err != nil {
				return nil, 0, nil, fmt.Errorf("invalid probe hint: %w", err)
			}
		}
		first = protocol.Frame{}
	}
	have, credit, err := s.readBitfieldCreditFrom(ctx, fc, pieceCount, wait, first)
	return have, credit, hint, err
}

func (s *Sender) readBitfieldAndCredit(ctx context.Context, fc transport.Framer, pieceCount int, wait time.Duration) (*state.Bitfield, uint32, error) {
	return s.readBitfieldCreditFrom(ctx, fc, pieceCount, wait, protocol.Frame{})
}

// readBitfieldCreditFrom reads the bitfield and credit frames; bfFrame is
// the bitfield when the caller already read it (Type != 0).
func (s *Sender) readBitfieldCreditFrom(ctx context.Context, fc transport.Framer, pieceCount int, wait time.Duration, bfFrame protocol.Frame) (*state.Bitfield, uint32, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	if bfFrame.Type == 0 {
		_ = fc.SetReadDeadline(time.Now().Add(wait))
		var err error
		bfFrame, err = readFrame(fc)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to read bitfield: %w", err)
		}
	}
	if bfFrame.Type != protocol.FrameBitfield {
		return nil, 0, fmt.Errorf("expected bitfield, got type %d", bfFrame.Type)
	}
	have, err := state.ParseBitfield(pieceCount, bfFrame.Payload)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid bitfield: %w", err)
	}

	fc.SetReadDeadline(time.Now().Add(30 * time.Second))
	crFrame, err := readFrame(fc)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to read credit: %w", err)
	}
	if crFrame.Type != protocol.FrameCredit {
		return nil, 0, fmt.Errorf("expected credit, got type %d", crFrame.Type)
	}
	credit, err := protocol.DecodeCredit(crFrame.Payload)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid credit: %w", err)
	}
	return have, credit, nil
}

type pieceSend struct {
	blocks      []chunk.Block
	hash        [32]byte
	got         map[uint32]struct{}
	gen         int
	hashSent    bool
	hashSending bool
	verifySent  bool
	retryVerify bool
	hashGen     int
	rejectGen   int
	rejects     int

	size    int64     // piece bytes (set by admit)
	probing bool      // probe hash out, blocks not queued yet
	queued  bool      // blocks handed to the scheduler
	noProbe bool      // no probe for this piece (P3); never send a mid-piece probe
	probeAt time.Time // when the probe went out (probe timeout)
	hashAt  time.Time // last hash frame written (RTT sample on the answer)

	// lastConn carried the piece's most recent block. A verify hash goes on
	// that connection while it is alive, so it cannot overtake the piece's
	// own blocks (the receiver serves each connection in order but
	// connections concurrently; a verify that wins the race is rejected and
	// the whole piece is resent).
	lastConn transport.Framer
	verifyAt time.Time // when the current verify hash went out
}

func (ps *pieceSend) complete() bool {
	return ps != nil && len(ps.got) >= len(ps.blocks) && len(ps.blocks) > 0
}

type v2xfer struct {
	s     *Sender
	sched *Scheduler
	m     *manifest.Manifest
	conns []transport.Framer
	feat  protocol.DataFeatures // optional data frames negotiated for this session

	mu           sync.Mutex
	pieces       map[uint32]*pieceSend
	watches      map[transport.Framer]*connWatch
	fatal        error
	live         int
	sent         atomic.Int64
	haveTotal    atomic.Int64
	curFile      atomic.Value
	pathFailOnce sync.Once
	digests      []hash.FileDigest
	counted      map[uint32]map[blockKey]struct{}
	ctx          context.Context
	awaitFinal   bool                      // receiver answers complete with FrameFinalVerify
	finalCh      chan protocol.FinalVerify // the answer, from a read loop
	scanTick     time.Duration             // test hook; 0 ⇒ 2s resume-scan ticks
	trace        *sendTrace                // FETCHY_SEND_TRACE diagnostics; nil when off
	win          sendWindow                // reader-owned in-flight window (sendwindow.go)
	est          rateEst                   // RTT and delivery-rate estimate for the window
	initCredit   uint32                    // receiver credit grant at join
	hint         *state.Bitfield           // receiver probe hint (P3); nil ⇒ probe all
	probeRR      int                       // reader-owned round robin for probe hashes
	persistMu    sync.Mutex                // serializes notePersistProgress across read loops
	src          *srcIdent                 // source of the file being streamed; nil ⇒ memory-only hash state
}

func (x *v2xfer) recordTracked() {
	x.mu.Lock()
	n := int32(len(x.pieces))
	x.mu.Unlock()
	for {
		cur := atomic.LoadInt32(&x.s.maxTracked)
		if n <= cur || atomic.CompareAndSwapInt32(&x.s.maxTracked, cur, n) {
			return
		}
	}
}

// track registers the blocks of one piece and its SHA-256 (from
// blockHasher.seal).
func (x *v2xfer) track(blocks []chunk.Block, sum [32]byte) {
	if len(blocks) == 0 {
		return
	}
	ps := &pieceSend{blocks: append([]chunk.Block(nil), blocks...), hash: sum}
	x.mu.Lock()
	x.pieces[blocks[0].Piece] = ps
	x.mu.Unlock()
}

func (x *v2xfer) setFatal(err error) {
	if err == nil {
		return
	}
	x.mu.Lock()
	if x.fatal == nil {
		x.fatal = err
	}
	x.mu.Unlock()
	x.sched.broadcast()
}

func (x *v2xfer) fatalErr() error {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.fatal
}

func (x *v2xfer) writerExit() {
	x.retryUnackedHashes()
	x.releaseProbes(0)
	x.mu.Lock()
	x.live--
	last := x.live == 0
	x.mu.Unlock()
	if last && !x.sched.Done() && x.fatalErr() == nil {
		x.signalPathFailed()
	}
	x.sched.broadcast()
}

// retryLostVerifies re-sends verify hashes that have waited longer than
// after for an answer. A verify on a live connection is not lost, only
// slow, so a short retry interval just makes the receiver re-read and hash
// the piece again (and, on another connection, can overtake the data).
// Verifies on a dead connection are re-armed by retryUnackedHashes.
func (x *v2xfer) retryLostVerifies(after time.Duration) {
	now := time.Now()
	x.mu.Lock()
	defer x.mu.Unlock()
	for p, ps := range x.pieces {
		if x.sched.hasPiece(p) {
			continue
		}
		if ps.complete() && !ps.hashSending && ps.verifySent && now.Sub(ps.verifyAt) >= after {
			ps.retryVerify = true
		}
	}
}

// verifyRetryAfter is how long a verify may go unanswered before it is
// re-sent: four smoothed round trips, at least 2s, at most the piece
// deadline.
func (x *v2xfer) verifyRetryAfter() time.Duration {
	d := 2 * time.Second
	x.est.mu.Lock()
	if r := 4 * x.est.srtt; r > d {
		d = r
	}
	x.est.mu.Unlock()
	if pd := x.s.config.pieceDeadline(); d > pd {
		d = pd
	}
	return d
}

func (x *v2xfer) retryUnackedHashes() {
	x.mu.Lock()
	defer x.mu.Unlock()
	for p, ps := range x.pieces {
		if x.sched.hasPiece(p) {
			continue
		}
		if ps.complete() {
			ps.retryVerify = true
			continue
		}
		if ps.hashSent {
			ps.hashSent = false
		}
	}
}

func (x *v2xfer) hashRetryLoop(ctx context.Context) {
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if x.sched.Done() {
				return
			}
			// Resend verify hashes for complete pieces still missing a
			// have after verifyRetryAfter. Do not clear probe-only
			// hashSent — that storms early hashes and double-counts rejects.
			x.retryLostVerifies(x.verifyRetryAfter())
			x.releaseProbes(x.s.config.pieceDeadline())
			x.s.workersMu.Lock()
			conns := append([]transport.Framer(nil), x.s.workers...)
			x.s.workersMu.Unlock()
			for _, fc := range conns {
				if fc == nil {
					continue
				}
				_ = x.sendPendingHash(fc)
			}
		}
	}
}

func (x *v2xfer) probeRejected(piece uint32) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	ps := x.pieces[piece]
	return ps != nil && ps.hashGen > 0 && ps.rejectGen >= ps.hashGen
}

func (x *v2xfer) waitHave(ctx context.Context, pieces []uint32) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := x.fatalErr(); err != nil {
			return err
		}
		all := true
		for _, p := range pieces {
			if !x.sched.hasPiece(p) {
				all = false
				break
			}
		}
		if all {
			return nil
		}
		x.sched.waitPieces(ctx.Done(), pieces)
	}
}

func (x *v2xfer) writeLoop(ctx context.Context, fc transport.Framer, w *connWatch) {
	var inflight *chunk.Block
	var inflightGen int
	var current uint32
	var hasCurrent bool
	ww := x.newWireWriter(fc, w)
	var idleAt time.Time // trace only: when this writer ran out of runnable blocks
	var idleWhy int64
	defer func() {
		if inflight != nil && x.pieceGen(inflight.Piece) == inflightGen {
			x.sched.Requeue(*inflight)
		}
		if hasCurrent {
			x.sched.releasePiece(current)
		}
	}()

	for {
		if err := ctx.Err(); err != nil {
			x.setFatal(err)
			return
		}
		if err := x.fatalErr(); err != nil {
			return
		}
		if w.closed.Load() {
			return
		}
		var blk chunk.Block
		var ok bool
		if hasCurrent {
			blk, ok = x.sched.nextFromPiece(current)
		}
		if !ok {
			if hasCurrent {
				x.sched.releasePiece(current)
				hasCurrent = false
			}
			blk, ok = x.sched.Next()
		}
		if !ok {
			if x.sched.Done() {
				return
			}
			if x.trace != nil && idleAt.IsZero() {
				idleAt = time.Now()
				idleWhy = x.sched.idleReason()
			}
			if err := x.sendPendingHash(fc); err != nil {
				return
			}
			x.sched.wait(ctx.Done())
			if w.closed.Load() {
				return
			}
			continue
		}
		if !idleAt.IsZero() {
			x.trace.ev("idle", uint32(w.id), time.Since(idleAt).Microseconds(), idleWhy)
			idleAt = time.Time{}
		}
		current = blk.Piece
		hasCurrent = true
		blkGen := x.pieceGen(blk.Piece)
		inflight = &blk
		inflightGen = blkGen
		typ, payload := ww.encode(blk)
		if err := ww.pace(ctx, len(payload)); err != nil {
			if ctx.Err() != nil {
				x.setFatal(ctx.Err())
			}
			return // deferred requeue of inflight
		}
		w.notePiece(blk.Piece)
		fc.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if err := writeFrame(fc, typ, payload); err != nil {
			if x.pieceGen(blk.Piece) == blkGen {
				x.sched.Requeue(blk)
			}
			inflight = nil
			return
		}
		w.noteWrite()
		x.trace.ev("blk", blk.Piece, int64(blk.Offset), int64(w.id))
		inflight = nil
		if x.pieceGen(blk.Piece) != blkGen {
			hasCurrent = false
			continue
		}
		x.noteWritten(fc, blk.Piece, blkGen, blk.Offset)
		if err := x.maybeSendHash(fc, blk.Piece); err != nil {
			return
		}
		if blk.LastInPiece {
			x.sched.releasePiece(current)
			hasCurrent = false
		}

		if x.countBlock(blk.Piece, blk.Offset, blk.Length) {
			x.emitProgress()
		}
	}
}

func (x *v2xfer) pieceGen(piece uint32) int {
	x.mu.Lock()
	defer x.mu.Unlock()
	if ps := x.pieces[piece]; ps != nil {
		return ps.gen
	}
	return 0
}

func (x *v2xfer) noteWritten(fc transport.Framer, piece uint32, gen int, offset uint32) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if ps := x.pieces[piece]; ps != nil && ps.gen == gen {
		ps.lastConn = fc
		if ps.got == nil {
			ps.got = make(map[uint32]struct{})
		}
		ps.got[offset] = struct{}{}
	}
}

func (x *v2xfer) maybeSendHash(fc transport.Framer, piece uint32) error {
	x.mu.Lock()
	ps := x.pieces[piece]
	if ps == nil || ps.hashSending {
		x.mu.Unlock()
		return nil
	}
	if x.sched.hasPiece(piece) {
		x.mu.Unlock()
		return nil
	}
	verify := ps.complete()
	if verify {
		if ps.verifySent && !ps.retryVerify {
			x.mu.Unlock()
			return nil
		}
		if lc := ps.lastConn; lc != nil && lc != fc {
			if w := x.watches[lc]; w != nil && !w.closed.Load() {
				x.mu.Unlock()
				return nil // the connection that carried the blocks sends it
			}
		}
	} else if ps.hashSent || ps.noProbe {
		x.mu.Unlock()
		return nil
	}
	ps.hashSending = true
	sum := ps.hash
	gen := ps.gen
	// Record hashGen before the write so a fast reject cannot arrive
	// while hashGen is still 0 and be dropped (rejectGen >= hashGen).
	if verify {
		if ps.hashGen < ps.gen+2 {
			ps.hashGen = ps.gen + 2
		}
	} else if ps.hashGen <= ps.gen {
		ps.hashGen = ps.gen + 1
	}
	x.mu.Unlock()

	fc.SetWriteDeadline(time.Now().Add(30 * time.Second))
	if err := writeFrame(fc, protocol.FrameHash, protocol.EncodeHash(piece, sum)); err != nil {
		x.mu.Lock()
		if ps := x.pieces[piece]; ps != nil && ps.gen == gen {
			ps.hashSending = false
		}
		x.mu.Unlock()
		return err
	}
	if w := x.watchOf(fc); w != nil {
		w.noteWrite()
		if x.trace != nil {
			v := int64(0)
			if verify {
				v = 1
			}
			x.trace.ev("hash", piece, v, int64(w.id))
		}
	}
	x.mu.Lock()
	if ps := x.pieces[piece]; ps != nil && ps.gen == gen {
		ps.hashSent = true
		ps.hashSending = false
		ps.hashAt = time.Now()
		if verify {
			ps.verifyAt = ps.hashAt
			if !ps.verifySent {
				ps.rejects = 0
			}
			ps.verifySent = true
			ps.retryVerify = false
		}
	}
	x.mu.Unlock()
	return nil
}

func (x *v2xfer) sendPendingHash(fc transport.Framer) error {
	x.mu.Lock()
	var pending []uint32
	for p, ps := range x.pieces {
		if x.sched.hasPiece(p) {
			continue
		}
		if ps.hashSending {
			continue
		}
		if ps.complete() && (!ps.verifySent || ps.retryVerify) {
			pending = append(pending, p)
		}
	}
	x.mu.Unlock()
	for _, p := range pending {
		if err := x.maybeSendHash(fc, p); err != nil {
			return err
		}
	}
	return nil
}

func (x *v2xfer) watchOf(fc transport.Framer) *connWatch {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.watches[fc]
}

func (x *v2xfer) readLoop(ctx context.Context, fc transport.Framer, w *connWatch) {
	for {
		if err := ctx.Err(); err != nil {
			return
		}
		// No early exit once every piece is acknowledged: after complete the
		// connection must be read until the receiver closes it. Closing a
		// socket that still holds unread data sends a reset, and a reset can
		// discard the digests and complete the receiver has not read yet.
		fc.SetReadDeadline(time.Now().Add(x.s.config.idleTimeout()))
		f, err := readFrame(fc)
		if err != nil {
			w.close()
			x.retryUnackedHashes()
			x.releaseProbes(0)
			x.sched.broadcast()
			return
		}
		w.noteRecv()
		switch f.Type {
		case 0:
			continue
		case protocol.FrameCredit:
			n, err := protocol.DecodeCredit(f.Payload)
			if err != nil {
				x.setFatal(fmt.Errorf("invalid credit: %w", err))
				return
			}
			x.sched.AddCredit(n)
			x.trace.ev("credit", 0, int64(n), int64(w.id))
		case protocol.FrameHave:
			p, err := protocol.DecodeHave(f.Payload)
			if err != nil {
				x.setFatal(fmt.Errorf("invalid have: %w", err))
				return
			}
			x.trace.ev("have", p, int64(w.id), 0)
			x.noteAck(p, true)
			if x.sched.MarkHave(p) {
				if _, _, length, ok := x.m.PieceSpan(p); ok {
					x.haveTotal.Add(length)
				}
			}
			x.bumpToHaveBytes()
			x.clearPieceDeadline(p)
			// Several read loops see haves at once now; notePersistProgress
			// writes plain Sender fields, so serialize the calls.
			x.persistMu.Lock()
			x.s.notePersistProgress()
			x.persistMu.Unlock()
			if x.s.config.OnHave != nil {
				x.s.config.OnHave(p)
			}
		case protocol.FrameReject:
			p, _, _, err := protocol.DecodeReject(f.Payload)
			if err != nil {
				x.setFatal(fmt.Errorf("invalid reject: %w", err))
				return
			}
			x.trace.ev("reject", p, int64(w.id), 0)
			x.onReject(p)
		case protocol.FrameRequest:
			p, off, length, err := protocol.DecodeRequest(f.Payload)
			if err != nil {
				x.setFatal(fmt.Errorf("invalid request: %w", err))
				return
			}
			x.sched.requeueRequest(p, off, length)
		case protocol.FrameFinalVerify:
			fv, err := protocol.DecodeFinalVerify(f.Payload)
			if err != nil {
				fv = protocol.FinalVerify{Version: protocol.FinalVerifyVersion, Result: protocol.VerifyFailed,
					Error: fmt.Sprintf("unreadable final verify from the receiver: %v", err)}
			}
			select {
			case x.finalCh <- fv:
			default:
			}
		default:
			continue
		}
	}
}

func (x *v2xfer) onReject(piece uint32) {
	if x.sched.hasPiece(piece) {
		return
	}
	x.mu.Lock()
	ps := x.pieces[piece]
	if ps == nil || ps.rejectGen >= ps.hashGen {
		x.mu.Unlock()
		return
	}
	// hashGen tells which hash this answers: gen+1 is a probe, gen+2 a
	// verify. It is set before the write, while verifySent is set after it,
	// so a fast reject of a verify could otherwise pass for a probe miss
	// and the piece would never be resent.
	if ps.hashGen < ps.gen+2 {
		// Hash-first probe miss: dest does not match yet. Send blocks.
		ps.rejectGen = ps.hashGen
		probing := ps.probing && !ps.queued
		x.mu.Unlock()
		x.noteAck(piece, false)
		if probing {
			x.enqueue(piece)
		}
		x.sched.broadcast()
		return
	}
	ps.rejectGen = ps.hashGen
	ps.rejects++
	rejects := ps.rejects
	blocks := ps.blocks
	ps.got = nil
	ps.gen++
	ps.hashSent = false
	ps.hashSending = false
	ps.verifySent = false
	ps.retryVerify = false
	x.mu.Unlock()
	if rejects > 1 {
		x.setFatal(fmt.Errorf("piece %d rejected after resend", piece))
		return
	}
	x.sched.requeueMissing(piece, blocks)
}
