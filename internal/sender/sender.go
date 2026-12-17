// Package sender provides functionality for sending files to a receiver.
package sender

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/os-info/Fetchy/internal/chunk"
	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/i18n"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/pathfind"
	"github.com/os-info/Fetchy/internal/peer"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/ratelimit"
	"github.com/os-info/Fetchy/internal/relaytoken"
	"github.com/os-info/Fetchy/internal/state"
	"github.com/os-info/Fetchy/internal/transport"
	"github.com/os-info/Fetchy/internal/walker"
)

// ProgressCallback is called with transfer progress updates.
type ProgressCallback func(bytesSent, totalBytes int64, currentFile string)

// HaveCallback is invoked when the sender receives a have for a piece.
// Tests use this to cancel after the first acknowledged piece.
type HaveCallback func(piece uint32)

// Config holds sender configuration.
type Config struct {
	ChunkSize     int64              // size of each chunk (default: 64MB)
	PieceSize     int64              // v2 piece size (default: 4 MiB)
	BlockSize     int64              // v2 block size (default: 256 KiB)
	Connections   int                // v2 data connections; default 4, clamp 1–16; 0 ⇒ 4
	Keepalive     time.Duration      // silence before a length-0 write; NewSender 0 ⇒ 120s; assign 0 after NewSender to disable
	IdleTimeout   time.Duration      // no-frame tear-down of one conn; 0 ⇒ 180s
	PieceDeadline time.Duration      // wait for have after a piece write; 0 ⇒ 30s
	SendWindow    int64              // v2 bytes of tracked, unacknowledged pieces; 0 ⇒ auto (credit + BDP, ≤ 256 MiB)
	NoProbeHint   bool               // do not ask the receiver for a probe hint (tests, A/B); probe every piece
	Address       string             // receiver address (host or host:port)
	ControlPort   int                // test hook: HTTPS control port; 0 ⇒ 443
	PSK           []byte             // pre-shared key for authentication
	OnProgress    ProgressCallback   // progress callback
	OnHave        HaveCallback       // optional; called on each received have
	OnPathFailed  func()             // called once when N data connections hit 0
	Limiter       *ratelimit.Limiter // bandwidth limiter (nil for unlimited)
	Parallel      int                // number of chunks to pipeline (default: 1 = sequential)
	DigestAlgos   []string           // whole-file digests (sha256, sha3-256); empty disables
	OnDigest      func(hash.FileDigest)
	OnPeer        func(peer string)
	OnStatus      func(msg string)
	OnWaitTick    func(msg string) // transient wait heartbeat, rendered in place
	Case          string           // optional operator tag; written on the manifest
	KeyID         string           // SNI / tenant id; empty ⇒ localhost (1.2.x collectors)
	Slot          string           // relay collector slot; prepends ALPN fetchy-relay.<slot>
	Exclude       []string         // glob or path-component patterns; directory send only
	Persist       bool             // redial with backoff until complete or ctx cancel
	Compress      bool             // ask for per-block adaptive LZ4 (sent only if the receiver agrees)
	SkipZero      bool             // ask for zero-block frames (sent only if the receiver agrees)
	StateDir      string           // source hash state for --digest resume; "" ⇒ <user cache>/fetchy/source-state
	// AckTimeout bounds the wait for the receiver's final verify after
	// complete; 0 ⇒ automatic (10 min plus the size at 50 MB/s).
	AckTimeout time.Duration
	// OnEvent receives custody events (connect, disconnect, redial, resume,
	// complete_sent, verify) for the hash-chained transfer log. data never
	// holds key material.
	OnEvent func(event string, data map[string]any)

	// RelayFallbacks are other addresses for the same collector (other
	// relays it parks on), tried in order when Address can't be reached,
	// on the first connect and on every --persist redial.
	RelayFallbacks []string
}

const (
	DefaultKeepalive     = 120 * time.Second
	defaultIdleTimeout   = 180 * time.Second
	defaultPieceDeadline = 30 * time.Second
)

func (c Config) idleTimeout() time.Duration {
	if c.IdleTimeout > 0 {
		return c.IdleTimeout
	}
	return defaultIdleTimeout
}

func (c Config) pieceDeadline() time.Duration {
	if c.PieceDeadline > 0 {
		return c.PieceDeadline
	}
	return defaultPieceDeadline
}

// Validation errors
var (
	ErrEmptyAddress   = errors.New("sender: address is required")
	ErrEmptyPSK       = errors.New("sender: PSK is required")
	ErrInvalidPSKSize = errors.New("sender: PSK must be at least 16 bytes")
	ErrNotConnected   = errors.New("sender: not connected")
	ErrPathNotExist   = errors.New("sender: path does not exist")
	ErrPathFailed     = errors.New("sender: all data connections failed")
)

// Validate checks that the configuration is valid.
func (c *Config) Validate() error {
	if c.Address == "" {
		return ErrEmptyAddress
	}
	if len(c.PSK) == 0 {
		return ErrEmptyPSK
	}
	if len(c.PSK) < 16 {
		return ErrInvalidPSKSize
	}
	return nil
}

// Sender handles sending files to a receiver.
type Sender struct {
	config    Config
	conn      transport.Framer
	session   *protocol.Session
	pieceSize uint32
	blockSize uint32
	maxConns  uint8

	// srcMem keeps this Send's source hash states (see srcstate.go) so a
	// redial resumes the whole-file digest even without the state directory.
	srcMu  sync.Mutex
	srcMem map[string]hash.HasherState
	// pruneOnce runs the stale source-state cleanup once per Sender.
	pruneOnce sync.Once

	// sessionID mirrors session.ID for readers on other goroutines (the
	// OnHave hook runs on the v2 read loop); session itself belongs to the
	// Send goroutine, which clears and replaces it on redial.
	sessionID atomic.Pointer[string]

	workersMu     sync.Mutex
	workers       []transport.Framer
	lastCredit    uint32
	injectedConns []transport.Framer
	injectedHint  *state.Bitfield // test hook: probe hint for injectedConns
	probes        int64           // probe hashes sent (atomic; tests)
	maxTracked    int32

	// wrapConn is a test hook: wraps the control connection before the
	// handshake (tests rewrite what goes on the wire). nil in production.
	wrapConn func(transport.Framer) transport.Framer

	pfMu         sync.Mutex
	pf           *pathfind.Client
	pfEP         pathfind.Endpoint
	addrIdx      int    // index into addrs() of the address that last worked
	activeAddr   string // address of the current session ("" = Address)
	pfSel        pathfind.Select
	pfNext       *pathfind.Select
	httpsCli     transport.MuxOpener
	manifestSent bool
	persistMu    sync.Mutex // guards pathRetries and persistFails (reset by every v2 read loop)
	pathRetries  int
	persistFails int
	persistSleep func(context.Context, time.Duration) error

	features protocol.DataFeatures // granted by the last handshake
	featNote sync.Once             // one "receiver lacks it" note per Sender
	wire     wireStats
	// finalVerify: the receiver negotiated the end-to-end acknowledgement.
	finalVerify  bool
	completeSent bool     // complete was written at least once in this Send
	verdict      *Verdict // end-to-end result of this Send
	attempts     int      // connection attempts in this Send (custody log)
}

// NewSender creates a new Sender with the given configuration.
func NewSender(config Config) *Sender {
	if config.ChunkSize <= 0 {
		config.ChunkSize = chunk.DefaultChunkSize
	}
	if config.Keepalive == 0 {
		config.Keepalive = DefaultKeepalive
	}
	return &Sender{
		config: config,
	}
}

// KillWorkers closes n live data connections. Tests use this to drop
// workers mid-transfer; remaining connections must finish the session.
func (s *Sender) KillWorkers(n int) {
	s.workersMu.Lock()
	defer s.workersMu.Unlock()
	for i := len(s.workers) - 1; i >= 0 && n > 0; i-- {
		if s.workers[i] != nil {
			_ = s.workers[i].SetWriteDeadline(time.Now())
			_ = s.workers[i].SetReadDeadline(time.Now())
			_ = s.workers[i].Close()
			n--
		}
	}
}

// Send transfers a file or directory to the receiver.
// Returns the manifest ID on success.
func (s *Sender) Send(ctx context.Context, path string) (manifestID string, err error) {
	// Validate config
	if err := s.config.Validate(); err != nil {
		return "", err
	}

	// Verify path exists
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", ErrPathNotExist
		}
		return "", fmt.Errorf("sender: failed to stat path: %w", err)
	}

	// Build manifest
	m, err := s.buildManifest(path, info)
	if err != nil {
		return "", fmt.Errorf("sender: failed to build manifest: %w", err)
	}
	s.applyCase(m)

	// Get the base path for reading chunks
	basePath := path
	if !info.IsDir() {
		basePath = filepath.Dir(path)
	}

	// Send using manifest
	if err := s.SendWithManifest(ctx, m, basePath); err != nil {
		return m.ID, err
	}

	return m.ID, nil
}

// SendWithManifest transfers using a pre-built manifest.
func (s *Sender) SendWithManifest(ctx context.Context, m *manifest.Manifest, basePath string) (err error) {
	// Validate config
	if err := s.config.Validate(); err != nil {
		return err
	}

	s.resetSourceState()
	s.completeSent = false
	s.verdict = nil
	s.attempts = 0
	defer func() {
		// Every piece was acknowledged and complete was sent, but no
		// final verify answer arrived: the result is unconfirmed, which is
		// neither success nor a known failure.
		if err != nil && s.completeSent && s.verdict == nil {
			s.verdict = &Verdict{Result: VerdictUnconfirmed, Reason: err.Error()}
			s.event("verify", map[string]any{"result": VerdictUnconfirmed, "reason": err.Error()})
			err = fmt.Errorf("%w: %w", ErrUnconfirmed, err)
		}
	}()
	piece, block := handshakeSizes(s.config, m)
	for {
		s.attempts++
		if err := s.connect(ctx, piece, block); err != nil {
			s.event("connect_failed", map[string]any{"attempt": s.attempts, "reason": err.Error()})
			if err := s.persistOrReturn(ctx, err, "sender: connection failed: %w"); err != nil {
				return err
			}
			continue
		}
		s.notePersistProgress()
		s.notePeer()
		s.noteConnectEvent()

		applyV2Sizes(m, int64(s.pieceSize), int64(s.blockSize))
		if err := m.Validate(); err != nil {
			s.close()
			return fmt.Errorf("sender: invalid manifest: %w", err)
		}

		if !s.manifestSent {
			if _, err := s.sendManifest(m); err != nil {
				if err := s.persistOrReturn(ctx, err, "sender: failed to send manifest: %w"); err != nil {
					return err
				}
				continue
			}
			s.manifestSent = true
		}

		err := s.sendPieces(ctx, m, basePath)
		if err == nil {
			s.close()
			return nil
		}
		if ctx.Err() == nil {
			s.event("disconnect", map[string]any{
				"attempt":       s.attempts,
				"reason":        err.Error(),
				"complete_sent": s.completeSent,
			})
		}
		if !s.retryAfterPathLoss(ctx, err) {
			if err := s.persistOrReturn(ctx, err, "sender: failed to send pieces: %w"); err != nil {
				return err
			}
		}
	}
}

func (s *Sender) noteConnectEvent() {
	if s.config.OnEvent == nil {
		return
	}
	data := map[string]any{"attempt": s.attempts, "final_verify": s.finalVerify}
	if s.conn != nil {
		data["peer"] = peer.Format(s.conn.RemoteAddr())
	}
	if s.session != nil {
		data["session"] = s.session.ID
	}
	if s.pf != nil {
		data["path"] = fmt.Sprintf("%s/%d", s.pfSel.Proto, s.pfSel.Port)
	}
	s.event("connect", data)
}

func (s *Sender) notePeer() {
	if s.config.OnPeer == nil || s.conn == nil {
		return
	}
	s.config.OnPeer(peer.Format(s.conn.RemoteAddr()))
}

// addrs is Address followed by RelayFallbacks.
func (s *Sender) addrs() []string {
	return append([]string{s.config.Address}, s.config.RelayFallbacks...)
}

// connect establishes connection and performs handshake. With relay
// fallbacks it tries the address that worked last first, then the others in
// order, so a redial after a relay drops moves to the next relay and the
// transfer resumes there.
func (s *Sender) connect(ctx context.Context, pieceSize, blockSize uint32) error {
	addrs := s.addrs()
	if s.addrIdx >= len(addrs) {
		s.addrIdx = 0
	}
	var firstErr error
	for k := 0; k < len(addrs); k++ {
		i := (s.addrIdx + k) % len(addrs)
		err := s.connectTo(ctx, addrs[i], pieceSize, blockSize)
		if err == nil {
			if i != s.addrIdx && s.config.OnStatus != nil {
				s.config.OnStatus(fmt.Sprintf("relay %s unreachable; connected through %s", addrs[s.addrIdx], addrs[i]))
			}
			s.addrIdx, s.activeAddr = i, addrs[i]
			return nil
		}
		if firstErr == nil {
			firstErr = err
		}
		if ctx.Err() != nil {
			break
		}
		if len(addrs) > 1 && s.config.OnStatus != nil {
			s.config.OnStatus(fmt.Sprintf("cannot reach %s: %v", addrs[i], err))
		}
	}
	return firstErr
}

// dataAddr is the address extra data connections dial: the one the
// current session connected through.
func (s *Sender) dataAddr() string {
	if s.activeAddr != "" {
		return s.activeAddr
	}
	return s.config.Address
}

func (s *Sender) connectTo(ctx context.Context, addr string, pieceSize, blockSize uint32) error {
	ep, err := pathfind.ParseEndpoint(addr)
	if err != nil {
		return err
	}
	if !ep.Pinned {
		return s.connectPathfind(ctx, ep, pieceSize, blockSize)
	}
	if s.config.Slot == "" {
		conn, err := transport.ConnectSNI(ep.String(), s.config.PSK, s.config.KeyID)
		if err != nil {
			return pathfind.ExplainReach(ep.String(), err)
		}
		return s.handshakeOn(conn, pieceSize, blockSize)
	}
	d := transport.TCPDialer{
		PSK:        s.config.PSK,
		ServerName: s.config.KeyID,
		NextProtos: s.relayALPNs(transport.ALPNFetchy),
	}
	conn, err := d.Dial(ctx, ep.String())
	if err != nil {
		return pathfind.ExplainReach(ep.String(), err)
	}
	return s.handshakeOn(conn, pieceSize, blockSize)
}

func (s *Sender) relayALPNs(base ...string) []string {
	if s == nil || s.config.Slot == "" {
		return base
	}
	return append([]string{relaytoken.RelayALPN(relaytoken.TokenID(s.config.Slot))}, base...)
}

func (s *Sender) handshakeOn(conn transport.Framer, pieceSize, blockSize uint32) error {
	if s.wrapConn != nil {
		conn = s.wrapConn(conn)
	}
	s.conn = conn
	if pieceSize == 0 {
		pieceSize = 4 << 20
	}
	if blockSize == 0 {
		blockSize = 256 << 10
	}

	handshaker := protocol.NewHandshaker(conn)
	want := protocol.DataFeatures{LZ4: s.config.Compress, ZeroBlocks: s.config.SkipZero}
	handshaker.RequestFeatures(want)
	sessionID, acceptedPiece, acceptedBlock, maxConns, err := handshaker.ClientHandshake(uuid.New().String(), pieceSize, blockSize, uint8(clampConnections(s.config.Connections)))
	if err != nil {
		conn.Close()
		s.conn = nil
		return fmt.Errorf("handshake failed: %w", err)
	}

	s.pieceSize = acceptedPiece
	s.blockSize = acceptedBlock
	s.maxConns = maxConns
	s.features = handshaker.Features()
	s.noteMissingFeatures(want)
	s.finalVerify = handshaker.Negotiated(protocol.FeatureFinalVerify)
	s.session = protocol.NewSession(sessionID, "", conn)
	s.sessionID.Store(&sessionID)
	return nil
}

func (s *Sender) controlPort() int {
	if s.config.ControlPort != 0 {
		return s.config.ControlPort
	}
	return 443
}

func (s *Sender) connectPathfind(ctx context.Context, ep pathfind.Endpoint, pieceSize, blockSize uint32) error {
	s.pfEP = ep
	s.hookPathFailed()

	if s.httpsCli == nil {
		cli, err := transport.DialHTTPSControlSNI(ctx, ep.DialAddr(s.controlPort()), s.config.PSK, s.config.KeyID, s.relayALPNs()...)
		if err != nil {
			return pathfind.ExplainReach(ep.DialAddr(s.controlPort()), err)
		}
		s.httpsCli = cli
		pf := &pathfind.Client{
			Ctrl:  cli,
			Probe: s.probe,
		}
		nonce := uuid.New().String()
		hello := pathfind.Hello{Version: 1, ClientID: uuid.New().String(), Nonce: nonce}
		sel, err := pf.Negotiate(ctx, hello)
		if err != nil {
			cli.Close()
			s.httpsCli = nil
			return err
		}
		s.pf = pf
		s.pfSel = sel
	} else if next := s.takeNextSelect(); next != nil {
		s.pfSel = *next
	}

	fr, err := s.dialSelected(ctx, ep, s.pfSel)
	if err != nil {
		return err
	}
	if s.session != nil {
		s.conn = fr
		return nil
	}
	return s.handshakeOn(fr, pieceSize, blockSize)
}

func (s *Sender) probe(ctx context.Context, c pathfind.Candidate) pathfind.Class {
	pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	switch c.Proto {
	case pathfind.ProtoTCP:
		d := transport.TCPDialer{PSK: s.config.PSK, ServerName: s.config.KeyID}
		if c.Port == 443 {
			d.NextProtos = s.relayALPNs(transport.ALPNFetchy)
		} else {
			d.NextProtos = s.relayALPNs()
		}
		fr, err := d.Dial(pctx, s.pfEP.DialAddr(c.Port))
		if err != nil {
			return pathfind.ClassifyDial(err)
		}
		_ = fr.Close()
		return pathfind.ClassOpen
	case pathfind.ProtoQUIC:
		err := (transport.QUICDialer{PSK: s.config.PSK, ServerName: s.config.KeyID}).Probe(pctx, s.pfEP.DialAddr(c.Port))
		if err != nil {
			return pathfind.ClassifyDial(err)
		}
		return pathfind.ClassOpen
	default:
		return pathfind.ClassFiltered
	}
}

func (s *Sender) dialCandidate(ctx context.Context, ep pathfind.Endpoint, proto pathfind.Proto, port int) (transport.Framer, error) {
	switch proto {
	case pathfind.ProtoTCP:
		d := transport.TCPDialer{PSK: s.config.PSK, ServerName: s.config.KeyID}
		if port == 443 {
			d.NextProtos = s.relayALPNs(transport.ALPNFetchy)
		} else {
			d.NextProtos = s.relayALPNs()
		}
		return d.Dial(ctx, ep.DialAddr(port))
	case pathfind.ProtoQUIC:
		return (transport.QUICDialer{PSK: s.config.PSK, ServerName: s.config.KeyID}).Dial(ctx, ep.DialAddr(port))
	default:
		return nil, fmt.Errorf("pathfind: unsupported proto %s", proto)
	}
}

func (s *Sender) dialSelected(ctx context.Context, ep pathfind.Endpoint, sel pathfind.Select) (transport.Framer, error) {
	if sel.Proto == pathfind.ProtoHTTPS && sel.Port == 0 {
		if s.httpsCli != nil {
			return s.httpsCli.OpenMux(ctx)
		}
		return nil, fmt.Errorf("pathfind: mux not available")
	}
	return s.dialCandidate(ctx, ep, sel.Proto, sel.Port)
}

func (s *Sender) hookPathFailed() {
	s.pfMu.Lock()
	defer s.pfMu.Unlock()
	if s.config.OnPathFailed != nil && s.pf != nil {
		// already wrapped after first negotiate
		return
	}
	user := s.config.OnPathFailed
	s.config.OnPathFailed = func() {
		if user != nil {
			user()
		}
		s.reportPathFailed()
	}
}

func (s *Sender) reportPathFailed() {
	s.pfMu.Lock()
	cli := s.pf
	sel := s.pfSel
	s.pfMu.Unlock()
	if cli == nil {
		return
	}
	next, err := cli.ReportFailed(context.Background(), pathfind.PathFailed{
		SessionID: sel.SessionID,
		Proto:     sel.Proto,
		Port:      sel.Port,
		Reason:    "data path died",
	})
	if err != nil {
		return
	}
	s.pfMu.Lock()
	s.pfNext = &next
	s.pfMu.Unlock()
}

func (s *Sender) takeNextSelect() *pathfind.Select {
	s.pfMu.Lock()
	defer s.pfMu.Unlock()
	n := s.pfNext
	s.pfNext = nil
	return n
}

func (s *Sender) canReroute() bool {
	s.pfMu.Lock()
	defer s.pfMu.Unlock()
	return s.pf != nil && s.pfNext != nil
}

const maxPathRetries = 8

// retryAfterPathLoss keeps the same send running after a dead data path
// (idle timeout, peer reset, NAT drop). Pathfind uses the next candidate
// when one exists; otherwise we reconnect and handshake again. Dest resume
// state is keyed by files, not transfer UUID, so the new session continues.
func (s *Sender) retryAfterPathLoss(ctx context.Context, err error) bool {
	if err == nil || !errors.Is(err, ErrPathFailed) || ctx.Err() != nil {
		s.closeData()
		return false
	}
	if s.canReroute() {
		s.closeData()
		s.event("redial", map[string]any{"kind": "reroute", "reason": err.Error()})
		if s.config.OnStatus != nil {
			s.config.OnStatus(i18n.T(i18n.KPathLost))
		}
		return true
	}
	s.persistMu.Lock()
	if s.pathRetries >= maxPathRetries && !s.config.Persist {
		s.persistMu.Unlock()
		s.closeData()
		return false
	}
	s.pathRetries++
	retry := s.pathRetries
	s.persistMu.Unlock()
	s.close()
	s.manifestSent = false
	s.event("redial", map[string]any{"kind": "path", "retry": retry, "reason": err.Error()})
	if s.config.OnStatus != nil {
		s.config.OnStatus(i18n.T(i18n.KReconnect))
	}
	return true
}

func (s *Sender) dialData(ctx context.Context) (transport.Framer, error) {
	if s.pf != nil {
		return s.dialSelected(ctx, s.pfEP, s.pfSel)
	}
	if s.config.Slot == "" {
		return transport.ConnectSNI(s.dataAddr(), s.config.PSK, s.config.KeyID)
	}
	d := transport.TCPDialer{
		PSK:        s.config.PSK,
		ServerName: s.config.KeyID,
		NextProtos: s.relayALPNs(transport.ALPNFetchy),
	}
	return d.Dial(ctx, s.dataAddr())
}

// sendManifest sends the manifest and receives resume state.
// Returns a map of chunks to skip (already received by receiver).
func (s *Sender) sendManifest(m *manifest.Manifest) (map[protocol.ChunkID]bool, error) {
	if s.session == nil {
		return nil, ErrNotConnected
	}

	// Metadata-only JSON: hashes travel as v2 hash frames.
	wire := m.WireCopy()
	// Say up front that digests will follow, so the receiver can refuse to
	// finalize if they never arrive (a dropped connection before complete).
	wire.DigestAlgos = append([]string(nil), s.config.DigestAlgos...)
	manifestJSON, err := wire.ToJSON()
	if err != nil {
		return nil, fmt.Errorf("failed to serialize manifest: %w", err)
	}

	if err := s.session.SendMessage(&protocol.Message{
		Type:    protocol.MsgManifest,
		Payload: json.RawMessage(manifestJSON),
	}); err != nil {
		return nil, fmt.Errorf("failed to send manifest: %w", err)
	}

	// Resume is the v2 bitfield; JSON ResumeState is no longer used.
	return map[protocol.ChunkID]bool{}, nil
}

// SendFromReader streams data from an io.Reader to the receiver on the v2
// piece/hash path. The wire manifest is metadata-only: PieceCount is set,
// Pieces is empty, and there is no per-64MiB Chunks list.
func (s *Sender) SendFromReader(ctx context.Context, reader io.Reader, fileName string, totalSize int64) error {
	if err := s.config.Validate(); err != nil {
		return err
	}

	m := manifest.NewManifest()
	m.PieceSize = s.config.PieceSize
	if m.PieceSize <= 0 {
		m.PieceSize = chunk.DefaultPieceSize
	}
	m.BlockSize = s.config.BlockSize
	if m.BlockSize <= 0 {
		m.BlockSize = chunk.DefaultBlockSize
	}

	m.AddFile(manifest.FileMeta{
		Path:       fileName,
		Size:       totalSize,
		Mode:       0600,
		PieceCount: manifest.PieceCountFor(totalSize, m.PieceSize),
	})
	s.applyCase(m)

	s.resetSourceState()
	piece, block := handshakeSizes(s.config, m)
	for {
		if err := s.connect(ctx, piece, block); err != nil {
			if err := s.persistOrReturn(ctx, err, "sender: connection failed: %w"); err != nil {
				return err
			}
			continue
		}
		s.notePersistProgress()
		s.notePeer()

		applyV2Sizes(m, int64(s.pieceSize), int64(s.blockSize))
		if err := m.Validate(); err != nil {
			s.close()
			return fmt.Errorf("sender: invalid manifest: %w", err)
		}

		if !s.manifestSent {
			if _, err := s.sendManifest(m); err != nil {
				if err := s.persistOrReturn(ctx, err, "sender: failed to send manifest: %w"); err != nil {
					return err
				}
				continue
			}
			s.manifestSent = true
		}

		err := s.sendPiecesFromReader(ctx, m, reader)
		if err == nil {
			s.close()
			return nil
		}
		if !s.retryAfterPathLoss(ctx, err) {
			if err := s.persistOrReturn(ctx, err, "sender: failed to send pieces: %w"); err != nil {
				return err
			}
		}
	}
}

// close tears down the connection. It does not send v2 complete or JSON
// TransferComplete — complete(ok=1) is sent only after a full bitfield.
func (s *Sender) close() error {
	s.session = nil
	err := s.closeData()
	if s.httpsCli != nil {
		_ = s.httpsCli.Close()
		s.httpsCli = nil
	}
	s.pfMu.Lock()
	s.pf = nil
	s.pfNext = nil
	s.pfMu.Unlock()
	return err
}

func (s *Sender) closeData() error {
	if s.conn == nil {
		return nil
	}
	err := s.conn.Close()
	s.conn = nil
	return err
}

// SendOn sends path on an already-handshaken connection (depot pull).
// The caller owns conn; this does not Close it on success.
func (s *Sender) SendOn(ctx context.Context, conn transport.Framer, sessionID string, piece, block uint32, path string) error {
	if conn == nil {
		return ErrNotConnected
	}
	s.conn = conn
	s.session = protocol.NewSession(sessionID, "", conn)
	s.sessionID.Store(&sessionID)
	s.pieceSize = piece
	s.blockSize = block
	s.maxConns = 1
	s.config.Connections = 1
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	m, err := s.buildManifest(path, info)
	if err != nil {
		return err
	}
	applyV2Sizes(m, int64(piece), int64(block))
	if err := m.Validate(); err != nil {
		return err
	}
	if _, err := s.sendManifest(m); err != nil {
		return err
	}
	base := path
	if !info.IsDir() {
		base = filepath.Dir(path)
	}
	return s.sendPieces(ctx, m, base)
}

func (s *Sender) applyCase(m *manifest.Manifest) {
	if m == nil || s.config.Case == "" {
		return
	}
	m.Case = manifest.SafeRelName(s.config.Case)
}

// buildManifest creates a manifest for the given path.
func (s *Sender) buildManifest(path string, info os.FileInfo) (*manifest.Manifest, error) {
	m := manifest.NewManifest()
	m.ChunkSize = s.config.ChunkSize
	m.PieceSize = s.config.PieceSize
	if m.PieceSize <= 0 {
		m.PieceSize = chunk.DefaultPieceSize
	}
	m.BlockSize = s.config.BlockSize
	if m.BlockSize <= 0 {
		m.BlockSize = chunk.DefaultBlockSize
	}

	if info.IsDir() {
		matcher := walker.NewMatcher(s.config.Exclude)
		err := filepath.Walk(path, func(filePath string, fileInfo os.FileInfo, err error) error {
			if err != nil {
				return err
			}

			relPath, err := filepath.Rel(path, filePath)
			if err != nil {
				return err
			}
			// Wire paths use '/' on every OS. A Windows sender used to put
			// '\' on the wire, and a Linux/macOS receiver then wrote
			// "sub\note.txt" as one file name instead of sub/note.txt.
			relPath = filepath.ToSlash(relPath)

			// Skip root
			if relPath == "." {
				return nil
			}

			if matcher.Match(relPath) {
				if fileInfo.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}

			meta, err := s.buildFileMeta(filePath, relPath, fileInfo)
			if err != nil {
				return err
			}

			m.AddFile(meta)
			return nil
		})
		if err != nil {
			return nil, err
		}
	} else {
		// Single file
		meta, err := s.buildFileMeta(path, filepath.Base(path), info)
		if err != nil {
			return nil, err
		}
		m.AddFile(meta)
	}

	return m, nil
}

// buildFileMeta creates file metadata including chunk info.
func (s *Sender) buildFileMeta(filePath, relPath string, info os.FileInfo) (manifest.FileMeta, error) {
	meta := manifest.FileMeta{
		Path:    relPath,
		Size:    info.Size(),
		Mode:    uint32(info.Mode()),
		ModTime: info.ModTime(),
		IsDir:   info.IsDir(),
	}
	if info.IsDir() {
		meta.PieceCount = 0
	}

	// v2: do not pre-hash the file into pieces[] or chunks[].
	return meta, nil
}
