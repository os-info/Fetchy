package sender

import (
	"context"
	"crypto/sha256"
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
	var credit uint32

	if len(s.injectedConns) > 0 {
		conns = append(conns, s.injectedConns...)
		have = state.NewBitfield(m.TotalPieces)
		credit = 4 << 20
		s.lastCredit = credit
	} else {
		if s.conn == nil {
			return nil, nil, ErrNotConnected
		}
		sid := protocol.SessionIDBytes(s.session.ID)
		fc0 := transport.Framer(s.conn)
		if err := writeFrame(fc0, protocol.FrameJoin, protocol.EncodeJoin(sid, 1)); err != nil {
			return nil, nil, fmt.Errorf("failed to send join: %w", err)
		}
		wait := bitfieldWait(m.TotalSize)
		if s.config.OnStatus != nil {
			s.config.OnStatus(i18n.T(i18n.KJoinWait, m.TotalPieces, wait.Round(time.Second)))
		}
		stopTick := startWaitTicker(s.config.OnWaitTick, i18n.T(i18n.KWaitBitfield), wait)
		var err error
		have, credit, err = s.readBitfieldAndCredit(ctx, fc0, m.TotalPieces, wait)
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
			if err := writeFrame(fc, protocol.FrameJoin, protocol.EncodeJoin(sid, 1)); err != nil {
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
		s:       s,
		sched:   NewScheduler(have, m.TotalPieces, credit),
		m:       m,
		conns:   conns,
		pieces:  make(map[uint32]*pieceSend),
		live:    len(conns),
		counted: make(map[uint32]map[blockKey]struct{}),
	}
	xfer.seedProgress()

	for _, fc := range conns {
		w := newConnWatch(xfer, fc)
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
	if err := x.writeDigests(); err != nil {
		return fmt.Errorf("failed to send digest: %w", err)
	}
	if err := x.writeComplete(); err != nil {
		return fmt.Errorf("failed to send complete: %w", err)
	}
	return nil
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

func (x *v2xfer) writeDigests() error {
	x.mu.Lock()
	ds := append([]hash.FileDigest(nil), x.digests...)
	x.mu.Unlock()
	if len(ds) == 0 {
		return nil
	}
	var last error
	for _, fc := range x.conns {
		if fc == nil {
			continue
		}
		if w := x.watchOf(fc); w != nil && w.closed.Load() {
			continue
		}
		for _, d := range ds {
			payload, err := protocol.EncodeDigest(d)
			if err != nil {
				return err
			}
			fc.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if err := writeFrame(fc, protocol.FrameDigest, payload); err != nil {
				last = err
				break
			}
		}
		if last == nil {
			return nil
		}
	}
	if last == nil {
		return fmt.Errorf("no data connections")
	}
	return last
}

func (x *v2xfer) hashReader(r io.Reader, name string, size int64) (io.Reader, func(), error) {
	if len(x.s.config.DigestAlgos) == 0 {
		return r, func() {}, nil
	}
	h, err := hash.NewFileHasher(x.s.config.DigestAlgos)
	if err != nil {
		return r, nil, err
	}
	if x.s.config.OnStatus != nil {
		x.s.config.OnStatus(i18n.T(i18n.KHashSource, name, strings.Join(x.s.config.DigestAlgos, ", ")))
	}
	return io.TeeReader(r, h), func() {
		d := h.Finish()
		if size > 0 && d.Bytes != size {
			return
		}
		d.Path = name
		d.Bytes = size
		x.noteDigest(d)
	}, nil
}

func (x *v2xfer) forgetPiece(p uint32) {
	x.mu.Lock()
	delete(x.pieces, p)
	delete(x.counted, p)
	x.mu.Unlock()
	x.sched.forgetPiece(p)
}

// sendPiecesFromReader streams r with at most two unsealed pieces: Next()
// is not called into piece p+2 until have arrives for piece p.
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
	return xfer.finish()
}

// sendPieces fans blocks across N connections using the scheduler.
// Each file is streamed with the same two-piece window as SendFromReader
// so a multi-TiB path never holds every Block.Data in RAM.
func (s *Sender) sendPieces(ctx context.Context, m *manifest.Manifest, basePath string) error {
	xfer, cleanup, err := s.startV2Xfer(ctx, m)
	if err != nil {
		return err
	}
	defer cleanup()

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

		f, err := os.Open(filepath.Join(basePath, fileMeta.Path))
		if err != nil {
			return fmt.Errorf("failed to open %s: %w", fileMeta.Path, err)
		}
		err = xfer.streamReader(ctx, f, fileMeta.Size, m.PieceSize, m.BlockSize, base, fileMeta.Path)
		f.Close()
		if err != nil {
			return err
		}
	}

	return xfer.finish()
}

// streamReader reads r one block at a time and keeps at most two unsealed
// pieces (track + scheduler catalog). A have for piece p must arrive before
// piece p+2 is read, then p is forgotten so Block.Data can be GC'd.
// Seekable sources skip the contiguous have-prefix; --digest then hashes dest
// at complete instead of re-reading the source from byte 0.
func (x *v2xfer) streamReader(ctx context.Context, r io.Reader, size, pieceSize, blockSize int64, base uint32, name string) error {
	x.curFile.Store(name)
	if size == 0 {
		return nil
	}
	skip := x.prefixHaveBytes(base)
	destOnly := false
	startOff := int64(0)
	if skip > 0 {
		if sk, ok := r.(io.Seeker); ok {
			if _, err := sk.Seek(skip, io.SeekStart); err != nil {
				return fmt.Errorf("resume seek: %w", err)
			}
			startOff = skip
			if len(x.s.config.DigestAlgos) > 0 {
				destOnly = true
				if x.s.config.OnStatus != nil {
					x.s.config.OnStatus(i18n.T(i18n.KResumeSkipHash, name, fmt.Sprintf("%.1f GB", float64(skip)/gib)))
				}
			}
		} else {
			skip = 0
		}
	}
	done := func() {}
	if !destOnly {
		var err error
		r, done, err = x.hashReader(r, name, size)
		if err != nil {
			return err
		}
	}
	defer done()
	br := chunk.NewBlockReaderAt(r, size, pieceSize, blockSize, base, startOff)
	scan := x.newResumeScan(x.prefixHaveBytes(base))
	if startOff > 0 {
		scan.note(startOff)
		scan.finish()
	}
	defer scan.finish()
	var cur []chunk.Block
	var unsealed []uint32
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := x.fatalErr(); err != nil {
			return err
		}
		if len(unsealed) >= 2 && len(cur) == 0 {
			oldest := unsealed[0]
			if err := x.waitHave(ctx, []uint32{oldest}); err != nil {
				return err
			}
			x.forgetPiece(oldest)
			unsealed = unsealed[1:]
		}

		blk, err := br.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("failed to read block: %w", err)
		}
		cur = append(cur, blk)
		if blk.LastInPiece {
			x.track(cur)
			x.recordTracked()
			x.sendProbeHashes([]uint32{blk.Piece})
			x.waitProbe(ctx, blk.Piece)
			if x.sched.hasPiece(blk.Piece) {
				if _, _, length, ok := x.m.PieceSpan(blk.Piece); ok {
					scan.note(length)
				}
			} else {
				scan.finish()
				x.sched.EnqueueFile(blk.Piece, cur)
			}
			unsealed = append(unsealed, blk.Piece)
			cur = nil
		}
	}
	if err := x.waitHave(ctx, unsealed); err != nil {
		return err
	}
	for _, p := range unsealed {
		x.forgetPiece(p)
	}
	if destOnly {
		x.noteDestOnlyDigest(name)
	}
	return nil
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

func (s *Sender) readBitfieldAndCredit(ctx context.Context, fc transport.Framer, pieceCount int, wait time.Duration) (*state.Bitfield, uint32, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	fc.SetReadDeadline(time.Now().Add(wait))
	bfFrame, err := readFrame(fc)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to read bitfield: %w", err)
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
}

func (ps *pieceSend) complete() bool {
	return ps != nil && len(ps.got) >= len(ps.blocks) && len(ps.blocks) > 0
}

type v2xfer struct {
	s     *Sender
	sched *Scheduler
	m     *manifest.Manifest
	conns []transport.Framer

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
	scanTick     time.Duration // test hook; 0 ⇒ 2s resume-scan ticks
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

func (x *v2xfer) track(blocks []chunk.Block) {
	grouped := make(map[uint32]*pieceSend)
	for _, b := range blocks {
		ps, ok := grouped[b.Piece]
		if !ok {
			ps = &pieceSend{}
			grouped[b.Piece] = ps
		}
		ps.blocks = append(ps.blocks, b)
	}
	for _, ps := range grouped {
		h := sha256.New()
		for _, b := range ps.blocks {
			h.Write(b.Data)
		}
		copy(ps.hash[:], h.Sum(nil))
	}
	x.mu.Lock()
	for p, ps := range grouped {
		x.pieces[p] = ps
	}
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
	x.mu.Lock()
	x.live--
	last := x.live == 0
	x.mu.Unlock()
	if last && !x.sched.Done() && x.fatalErr() == nil {
		x.signalPathFailed()
	}
	x.sched.broadcast()
}

func (x *v2xfer) retryLostVerifies() {
	x.mu.Lock()
	defer x.mu.Unlock()
	for p, ps := range x.pieces {
		if x.sched.hasPiece(p) {
			continue
		}
		if ps.complete() && !ps.hashSending {
			ps.retryVerify = true
		}
	}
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
			// have (lost on a killed conn). Do not clear probe-only
			// hashSent — that storms early hashes and double-counts rejects.
			x.retryLostVerifies()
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

// sendProbeHashes emits a hash frame for each piece whose source bytes are
// already hashed, so the receiver can have-immediately when dest matches.
func (x *v2xfer) sendProbeHashes(pieces []uint32) {
	if len(pieces) == 0 {
		return
	}
	x.s.workersMu.Lock()
	conns := append([]transport.Framer(nil), x.s.workers...)
	x.s.workersMu.Unlock()
	ci := 0
	for _, p := range pieces {
		if x.sched.hasPiece(p) {
			continue
		}
		for n := 0; n < len(conns); n++ {
			if len(conns) == 0 {
				break
			}
			fc := conns[ci%len(conns)]
			ci++
			if fc == nil {
				continue
			}
			if err := x.maybeSendHash(fc, p); err == nil {
				break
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

// waitProbe waits for a hash-first have or reject so matching dest bytes
// skip the piece body. The deadline is pieceDeadline (default 30s), not a
// short constant: 50ms loses to WAN RTT and re-sends every piece after
// Ctrl-C (new manifest id, empty bitfield).
func (x *v2xfer) waitProbe(ctx context.Context, piece uint32) {
	d := defaultPieceDeadline
	if x.s != nil {
		d = x.s.config.pieceDeadline()
	}
	deadline := time.Now().Add(d)
	for {
		if x.sched.hasPiece(piece) || x.probeRejected(piece) {
			return
		}
		if err := ctx.Err(); err != nil {
			return
		}
		if x.fatalErr() != nil {
			return
		}
		if !time.Now().Before(deadline) {
			return
		}
		x.sched.waitPieces(ctx.Done(), []uint32{piece})
	}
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
			if err := x.sendPendingHash(fc); err != nil {
				return
			}
			x.sched.wait(ctx.Done())
			if w.closed.Load() {
				return
			}
			continue
		}
		current = blk.Piece
		hasCurrent = true
		blkGen := x.pieceGen(blk.Piece)
		inflight = &blk
		inflightGen = blkGen
		w.notePiece(blk.Piece)
		fc.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if err := writeFrame(fc, protocol.FramePiece, protocol.EncodePiece(blk.Piece, blk.Offset, blk.Length, blk.Data)); err != nil {
			if x.pieceGen(blk.Piece) == blkGen {
				x.sched.Requeue(blk)
			}
			inflight = nil
			return
		}
		w.noteWrite()
		inflight = nil
		if x.pieceGen(blk.Piece) != blkGen {
			hasCurrent = false
			continue
		}
		x.noteWritten(blk.Piece, blkGen, blk.Offset)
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

func (x *v2xfer) noteWritten(piece uint32, gen int, offset uint32) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if ps := x.pieces[piece]; ps != nil && ps.gen == gen {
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
	} else if ps.hashSent {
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
	}
	x.mu.Lock()
	if ps := x.pieces[piece]; ps != nil && ps.gen == gen {
		ps.hashSent = true
		ps.hashSending = false
		if verify {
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
		if x.sched.Done() {
			return
		}
		fc.SetReadDeadline(time.Now().Add(x.s.config.idleTimeout()))
		f, err := readFrame(fc)
		if err != nil {
			w.close()
			x.retryUnackedHashes()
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
		case protocol.FrameHave:
			p, err := protocol.DecodeHave(f.Payload)
			if err != nil {
				x.setFatal(fmt.Errorf("invalid have: %w", err))
				return
			}
			if x.sched.MarkHave(p) {
				if _, _, length, ok := x.m.PieceSpan(p); ok {
					x.haveTotal.Add(length)
				}
			}
			x.bumpToHaveBytes()
			x.clearPieceDeadline(p)
			x.s.notePersistProgress()
			if x.s.config.OnHave != nil {
				x.s.config.OnHave(p)
			}
		case protocol.FrameReject:
			p, _, _, err := protocol.DecodeReject(f.Payload)
			if err != nil {
				x.setFatal(fmt.Errorf("invalid reject: %w", err))
				return
			}
			x.onReject(p)
		case protocol.FrameRequest:
			p, off, length, err := protocol.DecodeRequest(f.Payload)
			if err != nil {
				x.setFatal(fmt.Errorf("invalid request: %w", err))
				return
			}
			x.sched.requeueRequest(p, off, length)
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
	if !ps.verifySent {
		// Hash-first probe miss: dest does not match yet. Send blocks.
		ps.rejectGen = ps.hashGen
		x.mu.Unlock()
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

func (x *v2xfer) writeComplete() error {
	var last error
	for _, fc := range x.conns {
		if fc == nil {
			continue
		}
		if w := x.watchOf(fc); w != nil && w.closed.Load() {
			continue
		}
		fc.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if err := writeFrame(fc, protocol.FrameComplete, protocol.EncodeComplete(1)); err != nil {
			last = err
			continue
		}
		// One complete is enough for the session; do not block on idle extras.
		return nil
	}
	if last == nil {
		return fmt.Errorf("no data connections")
	}
	return last
}
