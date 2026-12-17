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

	"github.com/os-info/Fetchy/internal/custody"
	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/i18n"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/peer"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/state"
	"github.com/os-info/Fetchy/internal/transport"
	"github.com/os-info/Fetchy/internal/xferlog"
)

// creditPerConn is the join credit per connection. Credit is the number of
// bytes the sender may have in flight that the receiver has not yet verified.
// It must cover the bandwidth-delay product or senders sit idle waiting for
// it: at 100 ms round trip with 4 connections, 4 MiB per connection (16 MiB)
// left senders waiting about 14.5 s per 512 MiB for credit at 52 MB/s, and
// 16 MiB per connection (64 MiB) reached 83.6 MB/s.
//
// Credit does not size receiver heap. The receiver reads one block frame per
// connection at a time and writes it straight to disk, and reads one piece
// back to verify it, so its own memory stays at about connections × block
// size plus one piece per verifying connection whatever the grant. The bytes
// that credit allows in flight sit in the kernel socket buffers (bounded by
// tcp_rmem / tcp_wmem) and on the wire. See docs/tuning.md.
const creditPerConn uint32 = 16 << 20

// maxSessionCredit caps the join credit. 256 MiB covers 16 connections at
// 16 MiB each, and a 1 Gbit/s link up to about 2 s round trip. Senders before
// this change cap outstanding credit at 64 MiB themselves, so a larger grant
// is safe with them: they just use less of it.
const maxSessionCredit uint32 = 256 << 20

// creditPieceWindow is how many whole pieces the join credit covers.
//
// The sender keeps up to two pieces unsealed at once, and each one holds part
// of the credit while its blocks are in flight. Credit comes back only after a
// piece is verified (handleHash). If the grant is smaller than two pieces, each
// piece can end up waiting for credit the other one holds, and neither
// completes until the 30 s piece deadline: --piece-size 16 with 4 connections
// (16 MiB credit) crawled at 3.6 MB/s at 100 ms RTT. Two pieces fix the
// deadlock; two more let the next pieces start while the have for the last
// one is still on its way back.
const creditPieceWindow = 4

// sessionCredit is the credit granted at join: 16 MiB per connection, at least
// creditPieceWindow pieces, capped at 256 MiB. The cap is well above two of the
// largest pieces (manifest.MaxPieceSize), so two pieces always fit.
func sessionCredit(maxConns uint8, pieceSize int64) uint32 {
	if maxConns == 0 {
		maxConns = 4
	}
	n := uint64(maxConns) * uint64(creditPerConn)
	if pieceSize > 0 {
		if w := uint64(pieceSize) * creditPieceWindow; w > n {
			n = w
		}
	}
	if n > uint64(maxSessionCredit) {
		return maxSessionCredit
	}
	return uint32(n)
}

func writeFrame(conn transport.Framer, typ protocol.FrameType, payload []byte) error {
	inner, err := protocol.EncodeFrame(protocol.Frame{Type: typ, Payload: payload})
	if err != nil {
		return err
	}
	return conn.WriteMessage(inner)
}

func (r *Receiver) receiveV2(ctx context.Context, conn transport.Framer, sessionID string, maxConns uint8, feat protocol.DataFeatures, m *manifest.Manifest, writer *ChunkWriter, authID string) error {
	outDir := r.sessionOutputFor(authID, m)
	store, err := state.NewStore(outDir, state.ResumeKey(m), m.TotalPieces, m.PieceSize)
	if err != nil {
		return fmt.Errorf("failed to open state store: %w", err)
	}

	// Hashes of the pieces verified in earlier runs: a resume trusts them and
	// reads nothing back, and the final manifest needs no dest re-read. The
	// resume journal holds both the have-map and those hashes.
	hashes := make([][32]byte, m.TotalPieces)
	journal, have, err := r.openResume(store, m, hashes, outDir)
	if err != nil {
		return err
	}

	sid := protocol.SessionIDBytes(sessionID)
	sess := &v2Session{
		r:         r,
		m:         m,
		outDir:    outDir,
		authID:    authID,
		have:      have,
		hashes:    hashes,
		writer:    writer,
		done:      make(chan struct{}),
		maxConns:  maxConns,
		feat:      feat,
		credit:    sessionCredit(maxConns, m.PieceSize),
		joins:     1,
		sid:       sid,
		sessionID: sessionID,
		logRec:    newReceiverLog(conn, authID, m, outDir, have),
	}
	sess.commit = newPieceCommitter(writer, journal, func(err error) { sess.finish(err) })
	defer func() {
		if err := sess.commit.close(); err != nil {
			fmt.Fprintf(os.Stderr, "fetchy: warning: %v\n", err)
		}
	}()
	if r.config.RunningHash {
		sess.run = newRunningHash(sess, m, have)
		defer sess.run.close()
	}
	sess.appendXferLog()
	sess.openCustody()
	for i := 0; i < have.N(); i++ {
		if !have.Has(uint32(i)) {
			continue
		}
		if _, _, length, ok := m.PieceSpan(uint32(i)); ok {
			sess.gotBytes += length
		}
	}
	startData := map[string]any{
		"dest":         outDir,
		"files":        sess.logRec.FilesCount,
		"total_bytes":  m.TotalSize,
		"total_pieces": m.TotalPieces,
		"piece_size":   m.PieceSize,
		"max_conns":    int(maxConns),
	}
	if conn != nil {
		startData["peer"] = peer.Format(conn.RemoteAddr())
	}
	if authID != "" {
		startData["key_id"] = authID
	}
	if m.Case != "" {
		startData["case"] = m.Case
	}
	if len(m.DigestAlgos) > 0 {
		startData["digest_algos"] = m.DigestAlgos
	}
	sess.logEvent(custody.EventStart, startData)
	if n := have.Count(); n > 0 {
		sess.logEvent(custody.EventResume, map[string]any{
			"have_pieces":  n,
			"total_pieces": have.N(),
			"have_bytes":   sess.gotBytes,
		})
	}

	role, err := r.acceptJoin(conn, sessionID)
	if err != nil {
		return err
	}
	r.registerSession(sid, sess)
	defer r.unregisterSession(sid)
	if err := sess.sendBitfieldCredit(conn, role); err != nil {
		return err
	}
	if r.config.OnStatus != nil {
		r.config.OnStatus(i18n.T(i18n.KBitfieldSent,
			have.Count(), m.TotalPieces, sess.credit))
	}

	if !r.mux {
		go r.acceptExtraJoins(ctx, sessionID, maxConns, sess)
	}
	r.goServe(ctx, sess, conn)

	select {
	case <-ctx.Done():
		sess.finish(ctx.Err())
		sess.awaitComplete()
		return ctx.Err()
	case <-sess.done:
		sess.awaitComplete()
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
	have   *state.Bitfield
	hashes [][32]byte
	writer *ChunkWriter
	// commit makes verified pieces durable and journals them in batches.
	// nil (tests that build a bare session): each piece is synced at once
	// and nothing is journaled.
	commit *pieceCommitter

	completeMu    sync.Mutex // held by handleComplete; see awaitComplete
	mu            sync.Mutex
	gotBytes      int64
	live          int
	result        error
	finished      bool
	done          chan struct{}
	extra         []transport.Framer
	maxConns      uint8
	feat          protocol.DataFeatures // optional data frames granted in the handshake
	credit        uint32
	joins         int
	sid           [16]byte
	idleTimer     *time.Timer
	sourceDigests map[string]hash.FileDigest
	logRec        *xferlog.Record
	sessionID     string
	custody       *custody.Log          // hash-chained event log; nil if it could not be opened
	custodyHead   string                // custody head after the end record
	final         *protocol.FinalVerify // final verify result once known
	run           *runningHash          // nil unless receive --running-hash

	// digestLabels maps a normalized digest path to the path the sender put
	// on the wire, when they differ (an older Windows sender sent 'a\b').
	// Only the final hash uses it, so it matches the sender's own.
	digestLabels map[string]string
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
	if s.final != nil {
		s.logRec.VerifyResult = s.final.Result
		s.logRec.FinalHash = s.final.FinalHash
	}
	if s.custody != nil {
		s.logRec.CustodyLog = s.custody.Path()
		s.logRec.CustodyHead = s.custodyHead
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
// after live hits 0 while control is still up. It applies to a transfer
// that is still missing pieces and to one that already has every piece but
// has not yet seen the sender's digests and complete.
// It is a variable so tests can shorten it.
var pathfindIdleGrace = 3 * time.Second

// sendBitfieldCredit answers a join. A join whose role has
// protocol.JoinCapProbeHint gets the probe hint first (see probehint.go).
func (s *v2Session) sendBitfieldCredit(conn transport.Framer, role uint8) error {
	if role&protocol.JoinCapProbeHint != 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if err := s.sendProbeHint(conn); err != nil {
			return err
		}
	}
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
	s.mu.Unlock()
	// done is closed last: receiveV2 returns on it and the process may exit
	// right after, so the transfer log record and OnComplete must be done.
	s.endCustody(err)
	s.finishXferLog(err)
	if err == nil && cb != nil {
		cb(id, total)
	}
	close(s.done)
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
	if dead && keep {
		// The data path died. The sender may redial the same session (path
		// failed, next candidate) as long as the control session is up.
		// That holds for a transfer with every piece too: the sender may
		// not have seen the last haves before its connection dropped, and
		// still owes the receiver its digests and complete. Finalizing at
		// once would unregister the session and answer that redial with
		// "join session mismatch".
		s.joins = 0
		if s.r.controlAlive() {
			s.armIdleAbandonLocked()
			s.mu.Unlock()
			return
		}
		if !full {
			s.mu.Unlock()
			s.finish(fmt.Errorf("transfer incomplete: sender gone"))
			return
		}
	}
	s.mu.Unlock()
	if !dead {
		return
	}
	s.settle()
}

// settle ends a session that has no live connection and that nobody will
// rejoin: without every piece it fails, with every piece it completes.
func (s *v2Session) settle() {
	if !s.have.Full() {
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

// abandonIfIdle runs when the redial grace ends: a session still without a
// live connection is settled (see settle). A sender that lost the control
// session too is gone, so a transfer missing pieces is reported as such.
func (s *v2Session) abandonIfIdle() {
	s.mu.Lock()
	idle := s.live == 0 && !s.finished
	full := s.have != nil && s.have.Full()
	s.mu.Unlock()
	switch {
	case !idle:
	case full:
		s.settle()
	default:
		s.finish(fmt.Errorf("transfer incomplete: sender gone"))
	}
}

// abandonOnControlLoss runs when the last control session closed: nobody
// can redial, so a session missing pieces ends, and a complete one with no
// live connection is finalized now rather than after the grace.
func (s *v2Session) abandonOnControlLoss() {
	s.mu.Lock()
	finished := s.finished
	full := s.have != nil && s.have.Full()
	idle := s.live == 0
	s.mu.Unlock()
	switch {
	case finished:
	case !full:
		s.finish(fmt.Errorf("transfer incomplete: sender gone"))
	case idle:
		s.settle()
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
			role, err := r.acceptJoin(res.conn, sessionID)
			if err != nil {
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
			if err := sess.sendBitfieldCredit(res.conn, role); err != nil {
				res.conn.Close()
				reset()
				ch = startAccept()
				continue
			}
			sess.mu.Lock()
			sess.extra = append(sess.extra, res.conn)
			sess.mu.Unlock()
			joined++
			r.goServe(ctx, sess, res.conn)
			if joined >= int(maxConns) {
				return
			}
			reset()
			ch = startAccept()
		}
	}
}

// goServe runs the session's read loop for conn on its own goroutine, counted
// with the connection handlers so WaitHandlers also covers a loop that is
// still finishing a final hash or writing its answer after the handler that
// started it has returned.
func (r *Receiver) goServe(ctx context.Context, sess *v2Session, conn transport.Framer) {
	r.handlers.Add(1)
	go func() {
		defer r.handlers.Done()
		sess.serve(ctx, conn)
	}()
}

func (s *v2Session) serve(ctx context.Context, conn transport.Framer) {
	s.addLive(1)
	defer s.addLive(-1)
	s.logEvent(custody.EventConnect, map[string]any{"peer": peer.Format(conn.RemoteAddr())})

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
				s.logEvent(custody.EventDisconnect, map[string]any{
					"peer":   peer.Format(conn.RemoteAddr()),
					"reason": err.Error(),
				})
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
		case protocol.FramePieceLZ4, protocol.FrameZero:
			if err := s.handleCodedPiece(f.Type, f.Payload); err != nil {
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
			if !s.wantsFinalVerify(f.Payload) {
				if err := s.handleComplete(); err != nil {
					s.finish(err)
					return
				}
				s.finish(nil)
				return
			}
			// End-to-end acknowledgement: keep the connection alive while
			// the dest is hashed, then answer with the result. A complete
			// that arrives after this session already finished (a redial
			// asking again) is answered with the stored result.
			stop := startFinalKeepalive(conn)
			err := s.handleComplete()
			stop()
			s.sendFinalVerify(conn, err)
			if err != nil {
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

// awaitComplete waits for a handleComplete in flight. receiveV2 runs it
// before its caller finalizes the chunk writer, so a context cancelled while
// complete is being handled cannot make Finalize read the manifest that
// handleComplete is rewriting. The session must be finished first, so a
// complete that starts later finds it ended and touches nothing.
func (s *v2Session) awaitComplete() {
	s.completeMu.Lock()
	s.completeMu.Unlock() //nolint:staticcheck // SA2001: the lock/unlock is the barrier
}

// save makes the pieces verified so far durable and journaled (best effort:
// on failure they are not claimed, and the next run checks them again).
func (s *v2Session) save() {
	if err := s.flushResume(); err != nil {
		fmt.Fprintf(os.Stderr, "fetchy: warning: failed to save transfer state: %v\n", err)
	}
}

func (s *v2Session) flushResume() error {
	if s.commit == nil {
		return nil
	}
	return s.commit.flush()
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
	gotID, role, err := protocol.DecodeJoin(f.Payload)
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
	if err := sess.sendBitfieldCredit(conn, role); err != nil {
		return err
	}
	sess.mu.Lock()
	sess.extra = append(sess.extra, conn)
	sess.mu.Unlock()
	sess.serve(ctx, conn)
	return nil
}

// acceptJoin reads and checks a join and returns its role byte.
func (r *Receiver) acceptJoin(conn transport.Framer, sessionID string) (uint8, error) {
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	data, err := conn.ReadMessageWithLimit(transport.MaxV2FrameSize)
	if err != nil {
		return 0, fmt.Errorf("failed to read join: %w", err)
	}
	f, err := protocol.DecodeFrame(data)
	if err != nil {
		return 0, fmt.Errorf("failed to decode join: %w", err)
	}
	if f.Type != protocol.FrameJoin {
		return 0, fmt.Errorf("expected join, got type %d", f.Type)
	}
	gotID, role, err := protocol.DecodeJoin(f.Payload)
	if err != nil {
		return 0, fmt.Errorf("invalid join: %w", err)
	}
	want := protocol.SessionIDBytes(sessionID)
	if gotID != want {
		return 0, fmt.Errorf("join session mismatch")
	}
	return role, nil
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
	return s.writeBlock(piece, offset, length, data)
}

// writeBlock writes one block of original (decoded) bytes. Every data
// frame type ends here, so the piece verify that follows re-reads and
// hashes exactly what was written, whatever crossed the wire.
func (s *v2Session) writeBlock(piece, offset, length uint32, data []byte) error {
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
	at := pieceOff + int64(offset)
	if err := s.run.write(fileIndex, at, len(data), func() error { return s.writer.WriteAt(fileIndex, at, data) }); err != nil {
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
			// Accepted earlier but no longer matches on disk: the running
			// hash (if any) can't vouch for this file; the final read decides.
			s.run.invalidate(fileIndex, fmt.Sprintf("piece %d no longer matches its hash", piece))
			return nil
		}
		conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		_ = writeFrame(conn, protocol.FrameReject, protocol.EncodeReject(piece, 0, 1))
		return nil
	}

	// Verified. The have and credit go out now (the bytes are in the page
	// cache and match); the durable claim waits for the next batch, which
	// syncs the data before it journals the piece. A crash before that batch
	// loses only the claim: the next run re-checks this piece when the
	// sender offers its hash, and never trusts it unverified.
	s.mu.Lock()
	c := s.commit
	already := s.have.Has(piece)
	s.mu.Unlock()
	if !already && c == nil && s.writer != nil {
		if err := s.writer.Sync(fileIndex); err != nil {
			return fmt.Errorf("failed to fsync piece %d: %w", piece, err)
		}
	}
	s.mu.Lock()
	already = s.have.Has(piece)
	if !already {
		s.gotBytes += pieceLen
		s.have.Set(piece)
		if int(piece) < len(s.hashes) {
			s.hashes[piece] = sum
		}
	}
	s.mu.Unlock()
	if !already && c != nil {
		if err := c.add(state.JournalRecord{Type: state.RecordPiece, Piece: piece, Sum: sum}, pieceLen); err != nil {
			return fmt.Errorf("piece %d: %w", piece, err)
		}
	}
	s.run.verified(fileIndex, piece)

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
	// Match the digest to the manifest the way Validate normalized it: a
	// Windows sender before the separator fix announces 'sub\f.bin' for the
	// manifest's sub/f.bin. Only an exact manifest path is accepted after.
	wire := d.Path
	d.Path = manifest.NormalizeWirePath(wire)
	if s.m == nil || !filePathInManifest(s.m, d.Path) {
		return fmt.Errorf("digest: unknown path %q", wire)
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
	if wire != d.Path {
		if s.digestLabels == nil {
			s.digestLabels = make(map[string]string)
		}
		s.digestLabels[d.Path] = wire
	} else {
		delete(s.digestLabels, d.Path)
	}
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

// errSessionEnded is returned by handleComplete when the session was already
// ended (cancelled, abandoned): the files may be closed, so nothing is touched.
var errSessionEnded = errors.New("session already ended")

// missingDigests names the files whose source digest the sender announced
// (manifest digest_algos) and that has not arrived or lacks an announced
// algorithm. Empty files and directories have no digest. Call with s.mu held.
func (s *v2Session) missingDigests() []string {
	if s.m == nil || len(s.m.DigestAlgos) == 0 {
		return nil
	}
	var missing []string
	for _, f := range s.m.Files {
		if f.IsDir || f.Size == 0 {
			continue
		}
		d, ok := s.sourceDigests[f.Path]
		if !ok {
			missing = append(missing, f.Path)
			continue
		}
		if d.DestOnly {
			// A dest-only digest carries no source value to compare. A
			// sender that announces digests continues its source hash
			// across resumes instead (saved hash state), so this is absent.
			missing = append(missing, f.Path)
			continue
		}
		for _, a := range s.m.DigestAlgos {
			if d.Algos[a] == "" {
				missing = append(missing, f.Path)
				break
			}
		}
	}
	return missing
}

// beforeFinalHash, when set (tests only), runs in handleComplete after the
// resume journal flush and before the final hash.
var beforeFinalHash func(*v2Session)

func (s *v2Session) handleComplete() error {
	// One complete at a time, and never while receiveV2 is unwinding:
	// completeMu orders this against awaitComplete, which runs before the
	// chunk writer is finalized (both touch the manifest).
	s.completeMu.Lock()
	defer s.completeMu.Unlock()
	s.mu.Lock()
	if s.finished {
		s.mu.Unlock()
		return errSessionEnded
	}
	if !s.have.Full() {
		n := 0
		if s.have != nil {
			n = s.have.N() - s.have.Count()
		}
		err := fmt.Errorf("transfer incomplete: %d pieces missing", n)
		s.setFinal(s.buildFinal(protocol.VerifyFailed, err))
		s.mu.Unlock()
		return err
	}
	// Never finalize a transfer whose source digests were announced but did
	// not all arrive (the connection died before them): the files are
	// complete but not verified against the source. Fail it; the pieces and
	// state stay, so the next send resumes and delivers the digests.
	if missing := s.missingDigests(); len(missing) > 0 {
		err := fmt.Errorf("transfer unverified: source digest not received for %s (the sender announced %s); not finalized (the received pieces are kept; send again to resume)",
			strings.Join(missing, ", "), strings.Join(s.m.DigestAlgos, ", "))
		s.setFinal(s.buildFinal(protocol.VerifyFailed, err))
		s.mu.Unlock()
		s.save()
		return err
	}
	sources := make(map[string]hash.FileDigest, len(s.sourceDigests))
	for k, v := range s.sourceDigests {
		sources[k] = v
	}
	s.mu.Unlock()

	// Every piece durable and journaled before the final hash and finalize.
	// This must stay ahead of any finalize lock and of the final-verify ack
	// (the completion-ack change adds both): a sender told "verified" must find
	// every piece journaled if the receiver dies right after, and the final
	// hash must never run over pieces that a crash could still un-claim.
	if err := s.flushResume(); err != nil {
		return err
	}

	// One final hash per transfer and output dir: a redial that asks again
	// while the first session hashes waits, then reuses the stored result.
	unlock := s.r.lockFinalize(s.sessionDir(), s.m.ID)
	defer unlock()
	if fv, ok := s.cachedFinal(sources); ok {
		s.mu.Lock()
		s.setFinal(fv)
		s.mu.Unlock()
		if fv.Result != protocol.VerifyVerified {
			return fmt.Errorf("final verify (stored result): %s", fv.Error)
		}
		return nil
	}

	if beforeFinalHash != nil {
		beforeFinalHash(s)
	}
	if err := s.applyDestDigests(sources); err != nil {
		result := protocol.VerifyFailed
		var me *mismatchError
		if errors.As(err, &me) {
			result = protocol.VerifyMismatch
		}
		s.mu.Lock()
		fv := s.buildFinal(result, err)
		s.setFinal(fv)
		s.mu.Unlock()
		s.storeFinal(fv, sources)
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	fillHaveHashes(s.sessionDir(), s.m, s.have, s.hashes)
	if err := persistFinalManifest(s.sessionDir(), s.m, s.hashes); err != nil {
		err = fmt.Errorf("failed to persist final manifest: %w", err)
		s.setFinal(s.buildFinal(protocol.VerifyFailed, err))
		return err
	}
	if err := s.r.finalizeTransferV2(s.m, s.have, s.sessionDir()); err != nil {
		err = fmt.Errorf("failed to finalize transfer: %w", err)
		s.setFinal(s.buildFinal(protocol.VerifyFailed, err))
		return err
	}
	fv := s.buildFinal(protocol.VerifyVerified, nil)
	s.setFinal(fv)
	s.storeFinal(fv, sources)
	return nil
}

func (s *v2Session) applyDestDigests(sources map[string]hash.FileDigest) error {
	if len(sources) == 0 || s.m == nil {
		return nil
	}
	var mismatch *mismatchError
	// Collect the files to hash in manifest order, then hash them in one
	// call: big files one at a time, many small files in parallel
	// (hash.HashFiles). Results come back in this order, so the compare,
	// the manifest and the digest log lines stay in manifest order.
	type destJob struct {
		f     *manifest.FileMeta
		src   hash.FileDigest
		index int
		path  string
		algos []string
	}
	var items []destJob
	for i := range s.m.Files {
		f := &s.m.Files[i]
		if f.IsDir {
			continue
		}
		src, ok := sources[f.Path]
		if !ok {
			continue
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
		items = append(items, destJob{f: f, src: src, index: i, path: destPath, algos: algos})
	}
	if len(items) == 0 {
		s.run.close()
		return nil
	}
	// Files whose running hash covered every byte (receive --running-hash)
	// need no final read; every other file gets the full pass.
	byIndex := make(map[int]*destJob, len(items))
	for k := range items {
		byIndex[items[k].index] = &items[k]
	}
	running := s.run.finish(
		func(i int) []string {
			if it := byIndex[i]; it != nil {
				return it.algos
			}
			return nil
		},
		func(i int) string {
			if it := byIndex[i]; it != nil {
				return it.path
			}
			return ""
		})
	dests := make([]hash.FileDigest, len(items))
	var jobs []hash.FileJob
	var jobItem []int // jobs[j] is items[jobItem[j]]
	for k, it := range items {
		if d, ok := running[it.index]; ok {
			dests[k] = d
			if s.r.config.OnStatus != nil {
				s.r.config.OnStatus(fmt.Sprintf("dest digest %s: running hash covered all %d bytes (no final re-read)", it.f.Path, d.Bytes))
			}
			continue
		}
		jobs = append(jobs, hash.FileJob{Path: it.path, Algos: it.algos})
		jobItem = append(jobItem, k)
	}
	if len(jobs) > 0 {
		label := fmt.Sprintf("hash dest %d files", len(jobs))
		if len(jobs) == 1 {
			label = "hash dest " + items[jobItem[0]].f.Path
		}
		got, err := hash.HashFiles(context.Background(), jobs, hash.FilesHooks{
			OnStart: func(j int) {
				if s.r.config.OnStatus != nil {
					s.r.config.OnStatus(i18n.T(i18n.KHashDest, items[jobItem[j]].f.Path, strings.Join(jobs[j].Algos, ", ")))
				}
			},
			OnProgress: func(done, total int64) {
				if s.r.config.OnHashProgress != nil {
					s.r.config.OnHashProgress(done, total, label)
				}
			},
		})
		if err != nil {
			var je *hash.JobError
			if errors.As(err, &je) {
				return fmt.Errorf("digest dest %s: %w", items[jobItem[je.Index]].f.Path, je.Err)
			}
			return fmt.Errorf("digest dest: %w", err)
		}
		for j, d := range got {
			dests[jobItem[j]] = d
		}
	}
	for k, it := range items {
		f, src := it.f, it.src
		if !src.DestOnly {
			srcCopy := src
			f.SourceDigest = &srcCopy
		}
		dest := dests[k]
		dest.Path = f.Path
		if !src.DestOnly && dest.Running && hash.Compare(src, dest) != nil {
			// Never report a mismatch from the running hash alone: confirm
			// with the full read and report that.
			full, err := hash.HashFile(it.path, it.algos)
			if err != nil {
				return fmt.Errorf("digest dest %s: %w", f.Path, err)
			}
			fmt.Fprintf(os.Stderr, "fetchy: warning: %s: running dest hash disagreed with the source digest; re-read the whole file and used that result\n", f.Path)
			dest = full
			dest.Path = f.Path
		}
		ev := map[string]any{"path": f.Path, "side": "dest", "bytes": dest.Bytes, "algos": dest.Algos}
		var cmpErr error
		if !src.DestOnly {
			cmpErr = hash.Compare(src, dest)
			ev["match"] = cmpErr == nil
		} else {
			ev["note"] = "sender sent no source value (dest-only); not compared"
		}
		s.logEvent(custody.EventFileHash, ev)
		destCopy := dest
		f.DestDigest = &destCopy
		if cmpErr != nil {
			// Hash every file before failing, so the result names each
			// mismatched file and the log has every dest hash.
			if mismatch == nil {
				mismatch = &mismatchError{first: fmt.Sprintf("%s: %v", f.Path, cmpErr)}
			}
			mismatch.paths = append(mismatch.paths, f.Path)
			continue
		}
		if s.r.config.OnDigest != nil {
			s.r.config.OnDigest("dest", dest)
		}
	}
	if mismatch != nil {
		return mismatch
	}
	return nil
}

// endCustody writes the end record and closes the custody log.
func (s *v2Session) endCustody(err error) {
	if s == nil || s.custody == nil {
		return
	}
	data := map[string]any{"status": xferlog.StatusComplete}
	if err != nil {
		data["status"] = xferlog.StatusFailed
		if errors.Is(err, context.Canceled) {
			data["status"] = xferlog.StatusInterrupted
		}
		data["error"] = err.Error()
	}
	s.mu.Lock()
	if s.have != nil {
		data["have_pieces"] = s.have.Count()
		data["total_pieces"] = s.have.N()
	}
	if s.final != nil {
		data["verify_result"] = s.final.Result
	}
	s.mu.Unlock()
	s.logEvent(custody.EventEnd, data)
	head := s.custody.Head()
	s.mu.Lock()
	s.custodyHead = head
	s.mu.Unlock()
	_ = s.custody.Close()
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
