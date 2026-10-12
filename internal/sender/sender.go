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
	"time"

	"github.com/os-info/Fetchy/internal/chunk"
	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/i18n"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/pathfind"
	"github.com/os-info/Fetchy/internal/peer"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/ratelimit"
	"github.com/os-info/Fetchy/internal/relaytoken"
	"github.com/os-info/Fetchy/internal/transport"
	"github.com/os-info/Fetchy/internal/walker"
	"github.com/google/uuid"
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

	workersMu     sync.Mutex
	workers       []transport.Framer
	lastCredit    uint32
	injectedConns []transport.Framer
	maxTracked    int32

	pfMu         sync.Mutex
	pf           *pathfind.Client
	pfEP         pathfind.Endpoint
	pfSel        pathfind.Select
	pfNext       *pathfind.Select
	httpsCli     transport.MuxOpener
	manifestSent bool
	pathRetries  int
	persistFails int
	persistSleep func(context.Context, time.Duration) error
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
func (s *Sender) SendWithManifest(ctx context.Context, m *manifest.Manifest, basePath string) error {
	// Validate config
	if err := s.config.Validate(); err != nil {
		return err
	}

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

		err := s.sendPieces(ctx, m, basePath)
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

func (s *Sender) notePeer() {
	if s.config.OnPeer == nil || s.conn == nil {
		return
	}
	s.config.OnPeer(peer.Format(s.conn.RemoteAddr()))
}

// connect establishes connection and performs handshake.
func (s *Sender) connect(ctx context.Context, pieceSize, blockSize uint32) error {
	ep, err := pathfind.ParseEndpoint(s.config.Address)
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
	s.conn = conn
	if pieceSize == 0 {
		pieceSize = 4 << 20
	}
	if blockSize == 0 {
		blockSize = 256 << 10
	}

	handshaker := protocol.NewHandshaker(conn)
	sessionID, acceptedPiece, acceptedBlock, maxConns, err := handshaker.ClientHandshake(uuid.New().String(), pieceSize, blockSize, uint8(clampConnections(s.config.Connections)))
	if err != nil {
		conn.Close()
		s.conn = nil
		return fmt.Errorf("handshake failed: %w", err)
	}

	s.pieceSize = acceptedPiece
	s.blockSize = acceptedBlock
	s.maxConns = maxConns
	s.session = protocol.NewSession(sessionID, "", conn)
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
		if s.config.OnStatus != nil {
			s.config.OnStatus(i18n.T(i18n.KPathLost))
		}
		return true
	}
	if s.pathRetries >= maxPathRetries && !s.config.Persist {
		s.closeData()
		return false
	}
	s.pathRetries++
	s.close()
	s.manifestSent = false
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
		return transport.ConnectSNI(s.config.Address, s.config.PSK, s.config.KeyID)
	}
	d := transport.TCPDialer{
		PSK:        s.config.PSK,
		ServerName: s.config.KeyID,
		NextProtos: s.relayALPNs(transport.ALPNFetchy),
	}
	return d.Dial(ctx, s.config.Address)
}

// sendManifest sends the manifest and receives resume state.
// Returns a map of chunks to skip (already received by receiver).
func (s *Sender) sendManifest(m *manifest.Manifest) (map[protocol.ChunkID]bool, error) {
	if s.session == nil {
		return nil, ErrNotConnected
	}

	// Metadata-only JSON: hashes travel as v2 hash frames.
	manifestJSON, err := m.WireCopy().ToJSON()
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
