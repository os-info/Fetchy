package receiver

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/i18n"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/peer"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/state"
	"github.com/os-info/Fetchy/internal/transport"
	"github.com/os-info/Fetchy/internal/xferlog"
)

const creditPerConn uint32 = 4 << 20
const maxSessionCredit uint32 = 64 << 20

func sessionCredit(maxConns uint8) uint32 {
	if maxConns == 0 {
		maxConns = 4
	}
	n := uint32(maxConns) * creditPerConn
	if n > maxSessionCredit {
		return maxSessionCredit
	}
	return n
}

func writeFrame(conn transport.Framer, typ protocol.FrameType, payload []byte) error {
	inner, err := protocol.EncodeFrame(protocol.Frame{Type: typ, Payload: payload})
	if err != nil {
		return err
	}
	return conn.WriteMessage(inner)
}

func (r *Receiver) receiveV2(ctx context.Context, conn transport.Framer, sessionID string, maxConns uint8, m *manifest.Manifest, writer *ChunkWriter, authID string) error {
	outDir := r.sessionOutputFor(authID, m)
	store, err := state.NewStore(outDir, state.ResumeKey(m), m.TotalPieces, m.PieceSize)
	if err != nil {
		return fmt.Errorf("failed to open state store: %w", err)
	}

	hashes := make([][32]byte, m.TotalPieces)
	have, sc, err := r.restoreHave(store, m, hashes, outDir)
	if err != nil {
		return err
	}

	sid := protocol.SessionIDBytes(sessionID)
	sess := &v2Session{
		r:        r,
		m:        m,
		outDir:   outDir,
		authID:   authID,
		store:    store,
		have:     have,
		sc:       sc,
		hashes:   hashes,
		writer:   writer,
		done:     make(chan struct{}),
		maxConns: maxConns,
		credit:   sessionCredit(maxConns),
		joins:    1,
		sid:      sid,
		logRec:   newReceiverLog(conn, authID, m, outDir, have),
	}
	sess.appendXferLog()
	for i := 0; i < have.N(); i++ {
		if !have.Has(uint32(i)) {
			continue
		}
		if _, _, length, ok := m.PieceSpan(uint32(i)); ok {
			sess.gotBytes += length
		}
	}

	if err := r.acceptJoin(conn, sessionID); err != nil {
		return err
	}
	r.registerSession(sid, sess)
	defer r.unregisterSession(sid)
	if err := sess.sendBitfieldCredit(conn); err != nil {
		return err
	}
	if r.config.OnStatus != nil {
		r.config.OnStatus(i18n.T(i18n.KBitfieldSent,
			have.Count(), m.TotalPieces, sess.credit))
	}

	if !r.mux {
		go r.acceptExtraJoins(ctx, sessionID, maxConns, sess)
	}
	go sess.serve(ctx, conn)

	select {
	case <-ctx.Done():
		sess.finish(ctx.Err())
		return ctx.Err()
	case <-sess.done:
		sess.mu.Lock()
		err := sess.result
		sess.mu.Unlock()
		return err
	}
}

type v2Session struct {
	r      *Receiver
	m      *manifest.Manifest
	outDir string
	authID string
	store  *state.Store
	have   *state.Bitfield
	sc     state.Sidecar
	hashes [][32]byte
	writer *ChunkWriter

	mu            sync.Mutex
	gotBytes      int64
	live          int
	result        error
	finished      bool
	done          chan struct{}
	extra         []transport.Framer
	maxConns      uint8
	credit        uint32
	joins         int
	sid           [16]byte
	idleTimer     *time.Timer
	sourceDigests map[string]hash.FileDigest
	logRec        *xferlog.Record
}

func newReceiverLog(conn transport.Framer, authID string, m *manifest.Manifest, outDir string, have *state.Bitfield) *xferlog.Record {
	rec := xferlog.New(xferlog.RoleReceiver)
	if conn != nil {
		rec.Peer = peer.Format(conn.RemoteAddr())
	}
	rec.KeyID = authID
	rec.DestPath = outDir
	if m != nil {
		rec.Case = m.Case
		rec.TransferID = m.ID
		rec.TotalBytes = m.TotalSize
		rec.TotalPieces = m.TotalPieces
		for _, f := range m.Files {
			if f.IsDir {
				continue
			}
			rec.Files = append(rec.Files, xferlog.FileEntry{Path: f.Path, Size: f.Size})
			rec.FilesCount++
		}
	}
	if have != nil {
		rec.HavePieces = have.Count()
	}
	return rec
}

func (s *v2Session) appendXferLog() {
	if s == nil || s.logRec == nil || s.outDir == "" {
		return
	}
	if err := xferlog.AppendJSONL(xferlog.JSONLPath(s.outDir), s.logRec); err != nil {
		fmt.Fprintf(os.Stderr, "fetchy: warning: transfer log: %v\n", err)
	}
}

func (s *v2Session) finishXferLog(err error) {
	if s == nil || s.logRec == nil {
		return
	}
	status := xferlog.StatusComplete
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
		if errors.Is(err, context.Canceled) {
			status = xferlog.StatusInterrupted
		} else {
			status = xferlog.StatusFailed
		}
	}
	s.mu.Lock()
	if s.have != nil {
		s.logRec.HavePieces = s.have.Count()
		s.logRec.TotalPieces = s.have.N()
	}
	if s.m != nil {
		s.logRec.TransferID = s.m.ID
		s.logRec.TotalBytes = s.m.TotalSize
		var dest []hash.FileDigest
		for i := range s.m.Files {
			if s.m.Files[i].DestDigest != nil {
				dest = append(dest, *s.m.Files[i].DestDigest)
			}
		}
		s.logRec.DestDigests = dest
	}
	for _, d := range s.sourceDigests {
		if d.DestOnly {
			continue
		}
		s.logRec.SourceDigests = append(s.logRec.SourceDigests, d)
	}
	s.mu.Unlock()
	xferlog.Finish(s.logRec, status, errMsg)
	s.appendXferLog()
}

func (s *v2Session) sessionDir() string {
	if s.outDir != "" {
		return s.outDir
	}
	if s.r != nil {
		return s.r.sessionOutput(s.m)
	}
	return ""
}

// pathfindIdleGrace is how long a pathfind session waits for a redial join
// after live hits 0 while control is still up.
const pathfindIdleGrace = 3 * time.Second

func (s *v2Session) sendBitfieldCredit(conn transport.Framer) error {
	s.mu.Lock()
	bits := s.have.Bytes()
	s.mu.Unlock()
	conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	if err := writeFrame(conn, protocol.FrameBitfield, bits); err != nil {
		return fmt.Errorf("failed to send bitfield: %w", err)
	}
	conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	if err := writeFrame(conn, protocol.FrameCredit, protocol.EncodeCredit(s.credit)); err != nil {
		return fmt.Errorf("failed to send credit: %w", err)
	}
	return nil
}

func (s *v2Session) finish(err error) {
	s.mu.Lock()
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	if s.finished {
		if s.result == nil && err != nil {
			s.result = err
		}
		s.mu.Unlock()
		return
	}
	s.finished = true
	s.result = err
	extras := s.extra
	s.extra = nil
	id, total := "", int64(0)
	if s.m != nil {
		id, total = s.m.ID, s.m.TotalSize
	}
	var cb CompleteCallback
	if s.r != nil {
		cb = s.r.config.OnComplete
	}
	for _, c := range extras {
		_ = c.Close()
	}
	close(s.done)
	s.mu.Unlock()
	s.finishXferLog(err)
	if err == nil && cb != nil {
		cb(id, total)
	}
}

func (s *v2Session) addLive(delta int) {
	s.mu.Lock()
	s.live += delta
	if s.live < 0 {
		s.live = 0
	}
	if delta > 0 && s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	dead := s.live == 0 && !s.finished
	full := s.have != nil && s.have.Full()
	keep := s.r != nil && (s.r.mux || s.r.https != nil)
	if dead && !full && keep {
		s.joins = 0
		if !s.r.controlAlive() {
			s.mu.Unlock()
			s.finish(fmt.Errorf("transfer incomplete: sender gone"))
			return
		}
		s.armIdleAbandonLocked()
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	if !dead {
		return
	}
	if !full {
		s.finish(fmt.Errorf("transfer incomplete: %d pieces missing", s.have.N()-s.have.Count()))
		return
	}
	// Mux/HTTP2 Close can drop Complete after every piece is already have.
	// A full bitfield with no live conns is a finished transfer.
	if err := s.handleComplete(); err != nil {
		s.finish(err)
		return
	}
	s.finish(nil)
}

func (s *v2Session) armIdleAbandonLocked() {
	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	s.idleTimer = time.AfterFunc(pathfindIdleGrace, func() {
		s.abandonIfIdle()
	})
}

func (s *v2Session) abandonIfIdle() {
	s.mu.Lock()
	idle := s.live == 0 && !s.finished && (s.have == nil || !s.have.Full())
	s.mu.Unlock()
	if idle {
		s.finish(fmt.Errorf("transfer incomplete: sender gone"))
	}
}

func (s *v2Session) abandonOnControlLoss() {
	s.mu.Lock()
	keep := !s.finished && (s.have == nil || !s.have.Full())
	s.mu.Unlock()
	if keep {
		s.finish(fmt.Errorf("transfer incomplete: sender gone"))
	}
}

func (r *Receiver) acceptExtraJoins(ctx context.Context, sessionID string, maxConns uint8, sess *v2Session) {
	if r.listener == nil || maxConns <= 1 {
		return
	}

	type acc struct {
		conn transport.Framer
		err  error
	}
	startAccept := func() <-chan acc {
		ch := make(chan acc, 1)
		go func() {
			c, err := r.listener.Accept()
			ch <- acc{c, err}
		}()
		return ch
	}
	drain := func(ch <-chan acc) {
		go func() {
			res := <-ch
			if res.conn != nil {
				res.conn.Close()
			}
		}()
	}

	joined := 1
	ch := startAccept()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()

	reset := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(5 * time.Second)
	}

	for joined < int(maxConns) {
		select {
		case <-ctx.Done():
			drain(ch)
			return
		case <-sess.done:
			drain(ch)
			return
		case <-timer.C:
			drain(ch)
			return
		case res := <-ch:
			if res.err != nil {
				return
			}
			if err := r.acceptJoin(res.conn, sessionID); err != nil {
				res.conn.Close()
				reset()
				ch = startAccept()
				continue
			}
			if err := r.sameTenant(sess, res.conn); err != nil {
				res.conn.Close()
				reset()
				ch = startAccept()
				continue
			}
			if !sess.tryJoin() {
				res.conn.Close()
				return
			}
			if err := sess.sendBitfieldCredit(res.conn); err != nil {
				res.conn.Close()
				reset()
				ch = startAccept()
				continue
			}
			sess.mu.Lock()
			sess.extra = append(sess.extra, res.conn)
			sess.mu.Unlock()
			joined++
			go sess.serve(ctx, res.conn)
			if joined >= int(maxConns) {
				return
			}
			reset()
			ch = startAccept()
		}
	}
}

func (s *v2Session) serve(ctx context.Context, conn transport.Framer) {
	s.addLive(1)
	defer s.addLive(-1)

	for {
		select {
		case <-ctx.Done():
			s.finish(ctx.Err())
			return
		case <-s.done:
			return
		default:
		}

		conn.SetReadDeadline(time.Now().Add(180 * time.Second))
		data, err := conn.ReadMessageWithLimit(transport.MaxV2FrameSize)
		if err != nil {
			select {
			case <-ctx.Done():
				s.finish(ctx.Err())
			case <-s.done:
			default:
			}
			return
		}
		if len(data) == 0 {
			conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			_ = conn.WriteMessage(nil)
			continue
		}
		f, err := protocol.DecodeFrame(data)
		if err != nil {
			s.finish(fmt.Errorf("failed to decode frame: %w", err))
			return
		}
		switch f.Type {
		case protocol.FramePiece:
			if err := s.handlePiece(f.Payload); err != nil {
				s.save()
				s.finish(err)
				return
			}
		case protocol.FrameHash:
			if err := s.handleHash(conn, f.Payload); err != nil {
				s.save()
				s.finish(err)
				return
			}
		case protocol.FrameDigest:
			if err := s.handleDigest(f.Payload); err != nil {
				s.finish(err)
				return
			}
		case protocol.FrameComplete:
			if err := s.handleComplete(); err != nil {
				s.finish(err)
				return
			}
			s.finish(nil)
			return
		case 0:
			conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			_ = conn.WriteMessage(nil)
			continue
		default:
			s.save()
			s.finish(fmt.Errorf("unexpected frame type during transfer: %d", f.Type))
			return
		}
	}
}

func (s *v2Session) save() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.store.Save(s.have, s.sc); err != nil {
		fmt.Fprintf(os.Stderr, "fetchy: warning: failed to save transfer store: %v\n", err)
	}
}

func (r *Receiver) registerSession(sid [16]byte, sess *v2Session) {
	r.sessMu.Lock()
	if r.sessions == nil {
		r.sessions = make(map[[16]byte]*v2Session)
	}
	r.sessions[sid] = sess
	r.sessMu.Unlock()
}

func (r *Receiver) unregisterSession(sid [16]byte) {
	r.sessMu.Lock()
	delete(r.sessions, sid)
	r.sessMu.Unlock()
}

func (r *Receiver) lookupSession(sid [16]byte) *v2Session {
	r.sessMu.Lock()
	defer r.sessMu.Unlock()
	return r.sessions[sid]
}

func (s *v2Session) tryJoin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finished {
		return false
	}
	max := int(s.maxConns)
	if max <= 0 {
		max = 4
	}
	keep := s.r != nil && (s.r.mux || s.r.https != nil)
	if keep {
		// Pathfind redial may join before the dead conn's serve() has decremented live.
		if s.live >= max+1 {
			return false
		}
	} else if s.joins >= max {
		return false
	}
	s.joins++
	return true
}

func (r *Receiver) attachJoin(ctx context.Context, conn transport.Framer, data []byte) error {
	f, err := protocol.DecodeFrame(data)
	if err != nil {
		return fmt.Errorf("failed to decode join: %w", err)
	}
	if f.Type != protocol.FrameJoin {
		return fmt.Errorf("expected join, got type %d", f.Type)
	}
	gotID, _, err := protocol.DecodeJoin(f.Payload)
	if err != nil {
		return fmt.Errorf("invalid join: %w", err)
	}
	sess := r.lookupSession(gotID)
	if sess == nil {
		return fmt.Errorf("join session mismatch")
	}
	if err := r.sameTenant(sess, conn); err != nil {
		return err
	}
	if !sess.tryJoin() {
		return fmt.Errorf("extra join")
	}
	if err := sess.sendBitfieldCredit(conn); err != nil {
		return err
	}
	sess.mu.Lock()
	sess.extra = append(sess.extra, conn)
	sess.mu.Unlock()
	sess.serve(ctx, conn)
	return nil
}

func (r *Receiver) acceptJoin(conn transport.Framer, sessionID string) error {
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	data, err := conn.ReadMessageWithLimit(transport.MaxV2FrameSize)
	if err != nil {
		return fmt.Errorf("failed to read join: %w", err)
	}
	f, err := protocol.DecodeFrame(data)
	if err != nil {
		return fmt.Errorf("failed to decode join: %w", err)
	}
	if f.Type != protocol.FrameJoin {
		return fmt.Errorf("expected join, got type %d", f.Type)
	}
	gotID, _, err := protocol.DecodeJoin(f.Payload)
	if err != nil {
		return fmt.Errorf("invalid join: %w", err)
	}
	want := protocol.SessionIDBytes(sessionID)
	if gotID != want {
		return fmt.Errorf("join session mismatch")
	}
	return nil
}

// reconstructProgress emits throttled verify-progress status lines with
// rate and ETA. Silent when nothing exists on disk (fresh transfers).
func (r *Receiver) reconstructProgress(m *manifest.Manifest) func(done, total, matched int, bytes int64) {
	if r.config.OnStatus == nil {
		return nil
	}
	start := time.Now()
	last := start
	return func(done, total, matched int, bytes int64) {
		if bytes == 0 {
			return
		}
		now := time.Now()
		if done == total {
			r.config.OnStatus(i18n.T(i18n.KResumeVerifyDone,
				matched, total, now.Sub(start).Round(time.Second)))
			return
		}
		if now.Sub(last) < 2*time.Second {
			return
		}
		last = now
		elapsed := now.Sub(start).Seconds()
		rate := float64(bytes) / elapsed
		eta := "unknown"
		if rate > 0 && m.TotalSize > bytes {
			eta = (time.Duration(float64(m.TotalSize-bytes)/rate) * time.Second).Round(time.Second).String()
		}
		r.config.OnStatus(i18n.T(i18n.KResumeVerify,
			done, total, float64(done)*100/float64(total), matched, rate/1e6, eta))
	}
}

func (r *Receiver) restoreHave(store *state.Store, m *manifest.Manifest, hashes [][32]byte, outDir string) (*state.Bitfield, state.Sidecar, error) {
	sc := state.Sidecar{
		ManifestID: store.ID(),
		PieceSize:  m.PieceSize,
		PieceCount: m.TotalPieces,
	}
	if outDir == "" {
		outDir = r.sessionOutput(m)
	}
	cache, loaded, err := store.Load()
	if err != nil {
		if errors.Is(err, state.ErrStateNotFound) || errors.Is(err, state.ErrInvalidState) {
			// Absent or corrupt cache: reconstruct only pieces we have hashes for.
			if !knownHashFrom(hashes, 0) {
				return state.NewBitfield(m.TotalPieces), sc, nil
			}
			bf, rerr := state.ReconstructProgress(outDir, m, hashes, 0, r.reconstructProgress(m))
			if rerr != nil {
				return nil, sc, fmt.Errorf("failed to reconstruct bitfield: %w", rerr)
			}
			clearUnknownHashes(bf, hashes)
			return bf, sc, nil
		}
		return nil, sc, fmt.Errorf("failed to load store: %w", err)
	}

	dirtyFrom := loaded.DirtyFromPiece
	// Do not hash dest before the bitfield goes out. Unknown hashes (the
	// usual reconnect case) make Reconstruct a no-op; the sidecar prefix
	// is the have-map. Piece hashes for that prefix are filled at complete.
	var bf *state.Bitfield
	if knownHashFrom(hashes, int(dirtyFrom)) {
		var rerr error
		bf, rerr = state.ReconstructProgress(outDir, m, hashes, dirtyFrom, r.reconstructProgress(m))
		if rerr != nil {
			return nil, loaded, fmt.Errorf("failed to reconstruct bitfield: %w", rerr)
		}
		clearUnknownHashes(bf, hashes)
	} else {
		bf = state.NewBitfield(m.TotalPieces)
	}
	state.OverlayCache(bf, cache, dirtyFrom)
	return bf, loaded, nil
}

func clearUnknownHashes(bf *state.Bitfield, hashes [][32]byte) {
	// First-run / unknown hashes: do not treat an all-zero [32]byte as a real piece hash.
	var zero [32]byte
	for i, h := range hashes {
		if h == zero {
			bf.Clear(uint32(i))
		}
	}
}

func knownHashFrom(hashes [][32]byte, from int) bool {
	var unknown [32]byte
	for i := from; i < len(hashes); i++ {
		if hashes[i] != unknown {
			return true
		}
	}
	return false
}

// fillHaveHashes writes SHA-256 of dest bytes into hashes[i] for every
// have-bit whose hash is still unknown. Called at complete so reconnect
// can send the bitfield without hashing dest first.
func fillHaveHashes(outputDir string, m *manifest.Manifest, bf *state.Bitfield, hashes [][32]byte) {
	if bf == nil {
		return
	}
	var unknown [32]byte
	n := bf.N()
	if n > len(hashes) {
		n = len(hashes)
	}
	for i := 0; i < n; i++ {
		if !bf.Has(uint32(i)) || hashes[i] != unknown {
			continue
		}
		fileIndex, offset, length, ok := m.PieceSpan(uint32(i))
		if !ok || length <= 0 {
			bf.Clear(uint32(i))
			continue
		}
		path := filepath.Join(outputDir, m.Files[fileIndex].Path)
		if err := destWithinRoot(outputDir, path); err != nil {
			bf.Clear(uint32(i))
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			bf.Clear(uint32(i))
			continue
		}
		buf := make([]byte, length)
		got, err := f.ReadAt(buf, offset)
		f.Close()
		if err != nil || int64(got) != length {
			bf.Clear(uint32(i))
			continue
		}
		hashes[i] = sha256.Sum256(buf)
	}
}

func (s *v2Session) handlePiece(payload []byte) error {
	piece, offset, length, data, err := protocol.DecodePiece(payload)
	if err != nil {
		return fmt.Errorf("invalid piece frame: %w", err)
	}
	s.mu.Lock()
	already := s.have.Has(piece)
	s.mu.Unlock()
	if already {
		// Hash-first / sidecar-delete resume: disk already matched a hash
		// frame, so further bytes for this index are duplicates.
		return nil
	}
	fileIndex, pieceOff, pieceLen, ok := s.m.PieceSpan(piece)
	if !ok {
		return fmt.Errorf("unknown piece %d", piece)
	}
	if int64(offset)+int64(length) > pieceLen {
		return fmt.Errorf("piece %d block exceeds span", piece)
	}
	if err := s.writer.WriteAt(fileIndex, pieceOff+int64(offset), data); err != nil {
		return fmt.Errorf("failed to write piece %d: %w", piece, err)
	}
	return nil
}

func (s *v2Session) handleHash(conn transport.Framer, payload []byte) error {
	piece, sum, err := protocol.DecodeHash(payload)
	if err != nil {
		return fmt.Errorf("invalid hash frame: %w", err)
	}
	fileIndex, pieceOff, pieceLen, ok := s.m.PieceSpan(piece)
	if !ok {
		return fmt.Errorf("unknown piece %d", piece)
	}

	// One disk read: same-conn piece frames are already written before
	// this hash. Cross-conn or sidecar-delete resume matches immediately
	// when on-disk bytes are already correct. Do not sleep here — that
	// stalls serve() and leaves piece frames unprocessed.
	buf := make([]byte, pieceLen)
	n, err := s.writer.ReadAt(fileIndex, pieceOff, buf)
	okHash := false
	if err == nil && int64(n) == pieceLen {
		computed := sha256.Sum256(buf)
		okHash = subtle.ConstantTimeCompare(computed[:], sum[:]) == 1
	}
	if !okHash {
		s.mu.Lock()
		already := s.have.Has(piece)
		if !already {
			s.have.Clear(piece)
		}
		s.mu.Unlock()
		if already {
			return nil
		}
		conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		_ = writeFrame(conn, protocol.FrameReject, protocol.EncodeReject(piece, 0, 1))
		return nil
	}

	if err := s.writer.Sync(fileIndex); err != nil {
		return fmt.Errorf("failed to fsync piece %d: %w", piece, err)
	}

	s.mu.Lock()
	s.sc.FsyncGeneration++
	// Next index after this fsynced piece: OverlayCache copies [0, dirtyFrom).
	// Using `piece` (not piece+1) dropped the only have-bit when piece == 0.
	if piece+1 > s.sc.DirtyFromPiece {
		s.sc.DirtyFromPiece = piece + 1
	}
	s.sc.ManifestID = s.store.ID()
	s.sc.PieceSize = s.m.PieceSize
	s.sc.PieceCount = s.m.TotalPieces
	if !s.have.Has(piece) {
		s.gotBytes += pieceLen
	}
	s.have.Set(piece)
	if int(piece) < len(s.hashes) {
		s.hashes[piece] = sum
	}
	if err := s.store.Save(s.have, s.sc); err != nil {
		fmt.Fprintf(os.Stderr, "fetchy: warning: failed to save transfer store: %v\n", err)
	}
	s.mu.Unlock()

	conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	if err := writeFrame(conn, protocol.FrameHave, protocol.EncodeHave(piece)); err != nil {
		// Piece is already have; a dead conn must not tear down the session.
		return nil
	}
	// Replenish sender credit by the piece bytes just accepted.
	if pieceLen > 0 && pieceLen <= int64(^uint32(0)) {
		conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		_ = writeFrame(conn, protocol.FrameCredit, protocol.EncodeCredit(uint32(pieceLen)))
	}

	if s.r.config.OnProgress != nil {
		s.mu.Lock()
		got := s.gotBytes
		s.mu.Unlock()
		name := s.m.Files[fileIndex].Path
		s.r.config.OnProgress(got, s.m.TotalSize, name)
	}
	return nil
}

func (s *v2Session) handleDigest(payload []byte) error {
	d, err := protocol.DecodeDigest(payload)
	if err != nil {
		return err
	}
	if s.m == nil || !filePathInManifest(s.m, d.Path) {
		return fmt.Errorf("digest: unknown path %q", d.Path)
	}
	s.mu.Lock()
	if s.sourceDigests == nil {
		s.sourceDigests = make(map[string]hash.FileDigest, len(s.m.Files))
	}
	if _, exists := s.sourceDigests[d.Path]; !exists && len(s.sourceDigests) >= len(s.m.Files) {
		s.mu.Unlock()
		return fmt.Errorf("digest: too many entries")
	}
	s.sourceDigests[d.Path] = d
	s.mu.Unlock()
	if s.r != nil && s.r.config.OnDigest != nil && !d.DestOnly {
		s.r.config.OnDigest("source", d)
	}
	return nil
}

func filePathInManifest(m *manifest.Manifest, path string) bool {
	for i := range m.Files {
		if m.Files[i].Path == path {
			return true
		}
	}
	return false
}

func (s *v2Session) handleComplete() error {
	s.mu.Lock()
	if !s.have.Full() {
		n := 0
		if s.have != nil {
			n = s.have.N() - s.have.Count()
		}
		s.mu.Unlock()
		return fmt.Errorf("transfer incomplete: %d pieces missing", n)
	}
	sources := make(map[string]hash.FileDigest, len(s.sourceDigests))
	for k, v := range s.sourceDigests {
		sources[k] = v
	}
	s.mu.Unlock()

	if err := s.applyDestDigests(sources); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	fillHaveHashes(s.sessionDir(), s.m, s.have, s.hashes)
	if err := persistFinalManifest(s.sessionDir(), s.m, s.hashes); err != nil {
		return fmt.Errorf("failed to persist final manifest: %w", err)
	}
	if err := s.r.finalizeTransferV2(s.m, s.have, s.sessionDir()); err != nil {
		return fmt.Errorf("failed to finalize transfer: %w", err)
	}
	return nil
}

func (s *v2Session) applyDestDigests(sources map[string]hash.FileDigest) error {
	if len(sources) == 0 || s.m == nil {
		return nil
	}
	for i := range s.m.Files {
		f := &s.m.Files[i]
		if f.IsDir {
			continue
		}
		src, ok := sources[f.Path]
		if !ok {
			continue
		}
		srcCopy := src
		if !src.DestOnly {
			f.SourceDigest = &srcCopy
		}
		algos := make([]string, 0, len(src.Algos))
		for a := range src.Algos {
			algos = append(algos, a)
		}
		sort.Strings(algos)
		destPath := filepath.Join(s.sessionDir(), f.Path)
		if err := destWithinRoot(s.sessionDir(), destPath); err != nil {
			return err
		}
		if s.r.config.OnStatus != nil {
			s.r.config.OnStatus(i18n.T(i18n.KHashDest, f.Path, strings.Join(algos, ", ")))
		}
		dest, err := hash.HashFileProgress(destPath, algos, func(done, total int64) {
			if s.r.config.OnHashProgress != nil {
				s.r.config.OnHashProgress(done, total, "hash dest "+f.Path)
			}
		})
		if err != nil {
			return fmt.Errorf("digest dest %s: %w", f.Path, err)
		}
		dest.Path = f.Path
		if !src.DestOnly {
			if err := hash.Compare(src, dest); err != nil {
				return fmt.Errorf("%s: %w", f.Path, err)
			}
		}
		destCopy := dest
		f.DestDigest = &destCopy
		if s.r.config.OnDigest != nil {
			s.r.config.OnDigest("dest", dest)
		}
	}
	return nil
}

func persistFinalManifest(outputDir string, m *manifest.Manifest, hashes [][32]byte) error {
	var g int
	for i := range m.Files {
		pc := m.Files[i].PieceCount
		pieces := make([]string, pc)
		for j := 0; j < pc; j++ {
			if g < len(hashes) {
				pieces[j] = hex.EncodeToString(hashes[g][:])
			}
			g++
		}
		m.Files[i].Pieces = pieces
	}
	dir := filepath.Join(outputDir, ".fetchy-state")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := m.ToJSON()
	if err != nil {
		return err
	}
	path := filepath.Join(dir, m.ID+".manifest.json")
	tmp, err := os.CreateTemp(dir, ".manifest-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

func (r *Receiver) finalizeTransferV2(m *manifest.Manifest, have *state.Bitfield, outDir string) error {
	if !have.Full() {
		return fmt.Errorf("transfer incomplete: %d pieces missing", have.N()-have.Count())
	}

	if outDir == "" {
		outDir = r.sessionOutput(m)
	}
	for _, fileMeta := range m.Files {
		filePath := filepath.Join(outDir, fileMeta.Path)
		if err := destWithinRoot(outDir, filePath); err != nil {
			fmt.Fprintf(os.Stderr, "fetchy: warning: refusing to chmod %s: %v\n", fileMeta.Path, err)
			continue
		}
		if !fileMeta.IsDir && fileMeta.Size == 0 {
			if err := createEmptyDestFile(outDir, fileMeta.Path, os.FileMode(fileMeta.Mode)); err != nil {
				return fmt.Errorf("create empty file %s: %w", fileMeta.Path, err)
			}
		}
		if info, err := os.Lstat(filePath); err == nil && info.Mode()&os.ModeSymlink != 0 {
			fmt.Fprintf(os.Stderr, "fetchy: warning: refusing to chmod symlink %s\n", fileMeta.Path)
			continue
		}
		if fileMeta.IsDir {
			if err := os.Chmod(filePath, safeDirMode(os.FileMode(fileMeta.Mode))); err != nil {
				fmt.Fprintf(os.Stderr, "fetchy: warning: failed to set permissions on %s: %v\n", fileMeta.Path, err)
			}
			continue
		}
		if err := os.Chmod(filePath, safeFileMode(os.FileMode(fileMeta.Mode))); err != nil {
			fmt.Fprintf(os.Stderr, "fetchy: warning: failed to set permissions on %s: %v\n", fileMeta.Path, err)
		}
		if !fileMeta.ModTime.IsZero() {
			if err := os.Chtimes(filePath, fileMeta.ModTime, fileMeta.ModTime); err != nil {
				fmt.Fprintf(os.Stderr, "fetchy: warning: failed to set modification time on %s: %v\n", fileMeta.Path, err)
			}
		}
	}
	return nil
}
