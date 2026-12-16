// Package receiver provides functionality for receiving files from a sender.
package receiver

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/os-info/Fetchy/internal/hash"
	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/pathfind"
	"github.com/os-info/Fetchy/internal/peer"
	"github.com/os-info/Fetchy/internal/protocol"
	"github.com/os-info/Fetchy/internal/relay"
	"github.com/os-info/Fetchy/internal/relaytoken"
	"github.com/os-info/Fetchy/internal/transport"
)

// SECURITY: Default and upper bound for concurrent connections (H2 — HIGH).
// This counts TCP/QUIC/mux joins, not transfers: 4 joins per sender × N senders.
const (
	defaultMaxConcurrentConnections = 16
	maxMaxConcurrentConnections     = 256
)

// ProgressCallback is called with transfer progress updates.
type ProgressCallback func(bytesReceived, totalBytes int64, currentFile string)

// CompleteCallback is called once when a transfer finishes successfully.
// Long-running receive (no --once) uses this to print a summary and keep listening.
type CompleteCallback func(manifestID string, totalBytes int64)

// Config holds receiver configuration.
type Config struct {
	ListenAddr     string     // pin: single TCP listen (host:port); current behavior
	Listen         ListenSpec // when set: bind profile; 443 (or first TCP) is HTTPS control
	MuxOnly        bool       // test hook: control+mux only, Bound empty
	OutputDir      string     // directory to write received files
	PSK            []byte     // pre-shared key for authentication
	MaxConnections int        // concurrent joins (0 ⇒ 16, cap 256)
	OnProgress     ProgressCallback
	OnComplete     CompleteCallback
	OnDigest       func(role string, d hash.FileDigest)
	// OnStart is called once a transfer handshake+manifest is accepted.
	OnStart func(peer, transferID, keyID, caseTag string, files int, totalBytes int64)
	// OnStatus is a one-line operator message (hashing dest, etc.).
	OnStatus func(msg string)
	// OnHashProgress reports dest whole-file hashing after the transfer.
	OnHashProgress func(done, total int64, label string)
	KeyStore       *transport.KeyStore // multi-PSK; nil ⇒ single --key-file
	DepotRoot      string              // optional tool locker; enables op=get
	// OnDepotSend pulls one file on an already-handshaken conn (CLI wires sender).
	OnDepotSend func(ctx context.Context, conn transport.Framer, sessionID string, piece, block uint32, absPath string) error
	Relay       string           // host or host:port of fetchy relay, or several comma-separated (parks on each); exclusive with Listen/ListenAddr
	RelayToken  relaytoken.Token // required when Relay is set
	// DisableFinalVerify makes the receiver behave like a build without the
	// end-to-end completion acknowledgement: it does not offer the
	// final-verify feature and never answers complete. Compatibility tests
	// use it to stand in for an older receiver.
	DisableFinalVerify bool
	// RunningHash hashes large dest files while they arrive so the final
	// dest digest needs no full re-read when every piece landed in order
	// this session (see runhash.go). Off by default.
	RunningHash bool
}

// Validation errors
var (
	ErrEmptyListenAddr = errors.New("receiver: listen address is required")
	ErrEmptyOutputDir  = errors.New("receiver: output directory is required")
	ErrEmptyPSK        = errors.New("receiver: PSK is required")
	ErrInvalidPSKSize  = errors.New("receiver: PSK must be at least 16 bytes")
	ErrNotListening    = errors.New("receiver: not listening")
	errNoTransfer      = errors.New("receiver: idle or probe connection")
)

// Validate checks that the configuration is valid.
func (c *Config) hasListen() bool {
	return c.ListenAddr != "" || !c.Listen.empty() || c.MuxOnly || c.Relay != ""
}

func (c *Config) Validate() error {
	if c.Relay != "" {
		if c.ListenAddr != "" || !c.Listen.empty() {
			return fmt.Errorf("receiver: cannot combine --relay with --listen or --port")
		}
		if c.RelayToken.ID == "" || len(c.RelayToken.Secret) < 16 {
			return fmt.Errorf("receiver: --relay requires a token file")
		}
	}
	if !c.hasListen() {
		return ErrEmptyListenAddr
	}
	if c.OutputDir == "" {
		return ErrEmptyOutputDir
	}
	hasStore := c.KeyStore != nil && c.KeyStore.Len() > 0
	hasPSK := len(c.PSK) >= 16
	if hasStore && len(c.PSK) > 0 {
		return fmt.Errorf("receiver: cannot set both PSK and KeyStore")
	}
	if hasStore {
		return nil
	}
	if len(c.PSK) == 0 {
		return ErrEmptyPSK
	}
	if !hasPSK {
		return ErrInvalidPSKSize
	}
	return nil
}

func (c Config) maxConns() int {
	if c.MaxConnections <= 0 {
		return defaultMaxConcurrentConnections
	}
	if c.MaxConnections > maxMaxConcurrentConnections {
		return maxMaxConcurrentConnections
	}
	return c.MaxConnections
}

// SessionOutputDir is <base>, <base>/<case>, <base>/<keyID>, or
// <base>/<keyID>/<case>. keyID comes from the TLS session, never the manifest.
func SessionOutputDir(base, keyID, caseTag string) string {
	// Key IDs are already ParseKeyID-safe (dots allowed). Do not run
	// SafeRelName here — that would collapse acme.prod and acme_prod.
	if id, err := transport.ParseKeyID(keyID); err == nil {
		base = filepath.Join(base, string(id))
	} else if kid := manifest.SafeRelName(keyID); kid != "" {
		base = filepath.Join(base, kid)
	}
	if c := manifest.SafeRelName(caseTag); c != "" {
		return filepath.Join(base, c)
	}
	return base
}

func (r *Receiver) sessionOutput(m *manifest.Manifest) string {
	return r.sessionOutputFor("", m)
}

func (r *Receiver) sessionOutputFor(keyID string, m *manifest.Manifest) string {
	caseTag := ""
	if m != nil {
		caseTag = m.Case
	}
	return SessionOutputDir(r.config.OutputDir, keyID, caseTag)
}

func (r *Receiver) authenticatedID(conn transport.Framer) string {
	if r.config.KeyStore == nil {
		return ""
	}
	return string(transport.AuthenticatedKeyID(transport.FramerServerName(conn), r.config.KeyStore))
}

// sameTenant rejects a join whose TLS SNI maps to a different key than the
// session that owns the dest directory.
func (r *Receiver) sameTenant(sess *v2Session, conn transport.Framer) error {
	if r == nil || sess == nil || r.config.KeyStore == nil {
		return nil
	}
	got := r.authenticatedID(conn)
	if got != sess.authID {
		return fmt.Errorf("join key mismatch")
	}
	return nil
}

// Receiver handles receiving files from a sender.
type Receiver struct {
	config   Config
	listener *transport.Listener

	https    *transport.HTTPSControlServer
	parkLn   net.Listener
	dataLns  []transport.Accepter
	pf       *pathfind.Server
	incoming chan transport.Framer

	// mux is set by Start so extra joins share the accept loop.
	mux      bool
	sessMu   sync.Mutex
	sessions map[[16]byte]*v2Session
	controls int // live HTTPS pathfind control sessions
	tlsCfg   *tls.Config
	handlers sync.WaitGroup // connection handlers started by Start; see WaitHandlers
	sem      chan struct{}  // shared accept cap: data, control, QUIC, --once

	// finalMu guards finalLocks: one finalize per output dir and transfer
	// (see lockFinalize).
	finalMu    sync.Mutex
	finalLocks map[string]*sync.Mutex
}

func (r *Receiver) serverTLS() (*tls.Config, error) {
	if r.tlsCfg != nil {
		return r.tlsCfg, nil
	}
	var err error
	if r.config.KeyStore != nil {
		r.tlsCfg, err = transport.ServerTLSFromStore(r.config.KeyStore)
	} else {
		r.tlsCfg, err = transport.NewServerTLSConfig(r.config.PSK)
	}
	return r.tlsCfg, err
}

// NewReceiver creates a new Receiver with the given configuration.
func NewReceiver(config Config) *Receiver {
	return &Receiver{
		config:   config,
		sessions: make(map[[16]byte]*v2Session),
		sem:      make(chan struct{}, config.maxConns()),
	}
}

func (r *Receiver) acquireConn() bool {
	if r == nil || r.sem == nil {
		return true
	}
	select {
	case r.sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (r *Receiver) releaseConn() {
	if r == nil || r.sem == nil {
		return
	}
	select {
	case <-r.sem:
	default:
	}
}

func (r *Receiver) rejectMax(c interface{ Close() error }) {
	if c != nil {
		_ = c.Close()
	}
	fmt.Fprintf(os.Stderr, "fetchy: connection rejected — max concurrent connections reached\n")
}

// Close stops the listener if one is open.
func (r *Receiver) Close() error {
	var first error
	if r.listener != nil {
		first = r.listener.Close()
	}
	if r.https != nil {
		if err := r.https.Close(); err != nil && first == nil {
			first = err
		}
	}
	if r.parkLn != nil {
		if err := r.parkLn.Close(); err != nil && first == nil {
			first = err
		}
	}
	for _, ln := range r.dataLns {
		if err := ln.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Addr returns the listener address, or empty string if not listening.
func (r *Receiver) Addr() string {
	if r.https != nil {
		return r.https.Addr().String()
	}
	if r.listener != nil {
		return r.listener.Addr().String()
	}
	if len(r.dataLns) > 0 {
		return r.dataLns[0].Addr().String()
	}
	return ""
}

// BoundSummary lists ports that actually bound, e.g. "tcp/9443" or "tcp/443,udp/443".
func (r *Receiver) BoundSummary() string {
	if r.config.Relay != "" {
		// Relay mode dials out and binds no local port; the pathfind
		// profile still lists the defaults, which read as if 443/80 were open.
		return "relay (no local ports)"
	}
	if r.pf != nil && len(r.pf.Bound) > 0 {
		parts := make([]string, 0, len(r.pf.Bound))
		for _, c := range r.pf.Bound {
			parts = append(parts, fmt.Sprintf("%s/%d", c.Proto, c.Port))
		}
		if r.pf.Mux {
			parts = append(parts, "https-mux")
		}
		return strings.Join(parts, ",")
	}
	if a := r.Addr(); a != "" {
		return a
	}
	return "(not listening)"
}

// Listen starts listening without accepting connections.
// Call AcceptOne() or use Start()/ReceiveOne() after this.
func (r *Receiver) Listen() error {
	if err := r.config.Validate(); err != nil {
		return err
	}
	return r.bind()
}

func (r *Receiver) bind() error {
	if r.listener != nil || r.https != nil || len(r.dataLns) > 0 {
		return nil
	}
	if r.config.Relay != "" {
		return r.bindRelay()
	}
	if !r.config.Listen.empty() || r.config.MuxOnly {
		return r.bindProfile()
	}
	cfg, err := r.serverTLS()
	if err != nil {
		return err
	}
	listener, err := transport.NewServerListenerWithConfig(r.config.ListenAddr, cfg)
	if err != nil {
		return fmt.Errorf("receiver: failed to start listener: %w", err)
	}
	r.listener = listener
	return nil
}

func (r *Receiver) bindProfile() error {
	ports := r.config.Listen.TCP
	if len(ports) == 0 && r.config.MuxOnly {
		ports = []int{0}
	}
	controlWanted := 443
	has443 := false
	for _, p := range ports {
		if p == 443 {
			has443 = true
		}
	}
	if !has443 && len(ports) > 0 {
		controlWanted = ports[0]
	}

	type boundLn struct {
		port int
		ln   net.Listener
	}
	var got []boundLn
	for _, port := range ports {
		addr := net.JoinHostPort("", strconv.Itoa(port))
		if port == 0 {
			addr = "127.0.0.1:0"
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "fetchy: failed to bind tcp/%d: %v\n", port, err)
			continue
		}
		actual := port
		if ta, ok := ln.Addr().(*net.TCPAddr); ok {
			actual = ta.Port
		}
		got = append(got, boundLn{port: actual, ln: ln})
	}

	var bound []pathfind.Candidate
	var tcpSeq, quicSeq int
	if len(got) > 0 {
		controlIdx := 0
		for i, b := range got {
			if b.port == controlWanted {
				controlIdx = i
				break
			}
		}

		for i, b := range got {
			if i == controlIdx {
				cfg, err := r.serverTLS()
				if err != nil {
					b.ln.Close()
					return err
				}
				r.https = transport.NewHTTPSControlServerWithConfig(b.ln, cfg, true)
				if !r.config.MuxOnly {
					bound = append(bound, pathfind.Candidate{
						Proto: pathfind.ProtoTCP, Port: b.port,
						Pri: candidatePri(pathfind.ProtoTCP, b.port, &tcpSeq, &quicSeq),
					})
				}
				continue
			}
			cfg, err := r.serverTLS()
			if err != nil {
				b.ln.Close()
				return err
			}
			dl, err := transport.NewServerListenerOnConfig(b.ln, cfg)
			if err != nil {
				b.ln.Close()
				fmt.Fprintf(os.Stderr, "fetchy: failed to wrap tcp/%d: %v\n", b.port, err)
				continue
			}
			r.dataLns = append(r.dataLns, dl)
			bound = append(bound, pathfind.Candidate{
				Proto: pathfind.ProtoTCP, Port: b.port,
				Pri: candidatePri(pathfind.ProtoTCP, b.port, &tcpSeq, &quicSeq),
			})
		}
	}

	for _, port := range r.config.Listen.UDP {
		addr := net.JoinHostPort("", strconv.Itoa(port))
		if port == 0 {
			addr = "127.0.0.1:0"
		}
		cfg, err := r.serverTLS()
		if err != nil {
			return err
		}
		ln, err := transport.ListenQUICWithConfig(addr, cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "fetchy: failed to bind udp/%d: %v\n", port, err)
			continue
		}
		actual := port
		if ua, ok := ln.Addr().(*net.UDPAddr); ok {
			actual = ua.Port
		}
		r.dataLns = append(r.dataLns, ln)
		bound = append(bound, pathfind.Candidate{
			Proto: pathfind.ProtoQUIC, Port: actual,
			Pri: candidatePri(pathfind.ProtoQUIC, actual, &tcpSeq, &quicSeq),
		})
	}

	if r.https == nil && r.listener == nil && len(r.dataLns) == 0 {
		return fmt.Errorf("receiver: failed to bind any listen port")
	}
	r.pf = &pathfind.Server{Bound: bound, Mux: r.https != nil}
	r.mux = r.https != nil || len(r.dataLns) > 0
	return nil
}

func (r *Receiver) bindRelay() error {
	base := relay.ParkConfig{
		Relay:   r.config.Relay,
		Token:   r.config.RelayToken,
		MaxPark: r.config.maxConns(),
	}
	var park net.Listener
	if relays := relay.SplitRelays(r.config.Relay); len(relays) > 1 {
		// Park on every relay; a sender can come in through any of them.
		mp, err := relay.NewMultiParkListener(relays, base)
		if err != nil {
			return err
		}
		park = mp
	} else {
		if len(relays) == 1 {
			base.Relay = relays[0]
		}
		p, err := relay.NewParkListener(base)
		if err != nil {
			return err
		}
		park = p
	}
	cfg, err := r.serverTLS()
	if err != nil {
		_ = park.Close()
		return err
	}
	r.parkLn = park
	r.https = transport.NewHTTPSControlServerWithConfig(park, cfg, true)
	var tcpSeq, quicSeq int
	bound := []pathfind.Candidate{
		{Proto: pathfind.ProtoTCP, Port: 443, Pri: candidatePri(pathfind.ProtoTCP, 443, &tcpSeq, &quicSeq)},
		{Proto: pathfind.ProtoTCP, Port: 80, Pri: candidatePri(pathfind.ProtoTCP, 80, &tcpSeq, &quicSeq)},
	}
	r.pf = &pathfind.Server{Bound: bound, Mux: true}
	r.mux = true
	return nil
}

// Default advertised priorities: tcp/443=1, udp/443=2, tcp/80=3, mux last.
// Other TCP ports rank ahead of other QUIC ports so dedicated TCP wins unless Pri says otherwise.
func candidatePri(proto pathfind.Proto, port int, tcpSeq, quicSeq *int) int {
	switch {
	case proto == pathfind.ProtoTCP && port == 443:
		return 1
	case proto == pathfind.ProtoQUIC && port == 443:
		return 2
	case proto == pathfind.ProtoTCP && port == 80:
		return 3
	case proto == pathfind.ProtoTCP:
		*tcpSeq++
		return 10 + *tcpSeq
	default:
		*quicSeq++
		return 20 + *quicSeq
	}
}

// Bound returns a copy of advertised pathfind candidates.
func (r *Receiver) Bound() []pathfind.Candidate {
	if r.pf == nil {
		return nil
	}
	out := make([]pathfind.Candidate, len(r.pf.Bound))
	copy(out, r.pf.Bound)
	return out
}

// SetBound replaces advertised pathfind candidates. Tests use this to
// advertise a closed TCP port next to a live QUIC listener.
func (r *Receiver) SetBound(c []pathfind.Candidate) {
	if r.pf == nil {
		return
	}
	r.pf.Bound = append([]pathfind.Candidate(nil), c...)
}

// CloseDataListeners closes dedicated TCP/QUIC data listeners. HTTPS control
// and mux stay up. Tests use this to force PathFailed onto mux.
func (r *Receiver) CloseDataListeners() {
	for _, ln := range r.dataLns {
		_ = ln.Close()
	}
	r.dataLns = nil
}

// AcceptOne accepts a single connection and handles the transfer.
func (r *Receiver) AcceptOne(ctx context.Context) error {
	if r.listener == nil {
		return ErrNotListening
	}
	defer r.listener.Close()

	conn, err := r.listener.Accept()
	if err != nil {
		return fmt.Errorf("receiver: failed to accept connection: %w", err)
	}

	return r.handleConnection(ctx, conn)
}

// Start begins listening for incoming transfers.
// Blocks until context is cancelled.
func (r *Receiver) Start(ctx context.Context) error {
	if err := r.config.Validate(); err != nil {
		return err
	}
	if err := r.bind(); err != nil {
		return err
	}
	defer r.Close()

	if r.https != nil || len(r.dataLns) > 0 {
		return r.startPathfind(ctx)
	}
	if r.listener == nil {
		return ErrNotListening
	}

	r.mux = true
	// Accept does not watch ctx; close the listener so Ctrl-C / SIGTERM
	// stops an idle --port receiver instead of leaving it blocked.
	stop := context.AfterFunc(ctx, func() { r.listener.Close() })
	defer stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		conn, err := r.listener.Accept()
		if err != nil {
			// Check if context was cancelled
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
				// Log error and continue accepting
				continue
			}
		}

		if !r.acquireConn() {
			r.rejectMax(conn)
			continue
		}

		// Handle connection in goroutine
		r.handlers.Add(1)
		go func(c transport.Framer) {
			defer r.handlers.Done()
			defer r.releaseConn()
			if err := r.handleConnection(ctx, c); err != nil {
				// Log error - in production this would use a proper logger
				fmt.Fprintf(os.Stderr, "fetchy: connection error: %v\n", err)
			}
		}(conn)
	}
}

// WaitHandlers blocks until every connection handler that Start launched, and
// the session read loops they started, have returned (AcceptOne counts the
// read loops too). That includes a final
// hash or finalize still running after the context ended. Call it after Start
// returned; Start does not wait itself, so a shutdown never stalls behind a
// long hash. Tests use it so nothing writes into their temp dir while it is
// removed.
func (r *Receiver) WaitHandlers() { r.handlers.Wait() }

// ReceiveOne accepts a single transfer then stops.
func (r *Receiver) ReceiveOne(ctx context.Context) error {
	if err := r.config.Validate(); err != nil {
		return err
	}
	if err := r.bind(); err != nil {
		return err
	}
	defer r.Close()

	if r.https != nil || len(r.dataLns) > 0 {
		return r.receiveOnePathfind(ctx)
	}
	if r.listener == nil {
		return ErrNotListening
	}

	stop := context.AfterFunc(ctx, func() { r.listener.Close() })
	defer stop()
	conn, err := r.listener.Accept()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("receiver: failed to accept connection: %w", err)
	}
	defer conn.Close()

	return r.handleConnection(ctx, conn)
}

func (r *Receiver) startPathfind(ctx context.Context) error {
	r.mux = true
	r.startAccepts(ctx)
	go r.serveControls(ctx)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		conn, err := r.acceptIncoming(ctx)
		if err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
				continue
			}
		}
		if !r.acquireConn() {
			r.rejectMax(conn)
			continue
		}
		go func(c transport.Framer) {
			defer r.releaseConn()
			if err := r.handleConnection(ctx, c); err != nil && !errors.Is(err, errNoTransfer) {
				fmt.Fprintf(os.Stderr, "fetchy: connection error: %v\n", err)
			}
		}(conn)
	}
}

func (r *Receiver) receiveOnePathfind(ctx context.Context) error {
	r.mux = true
	r.startAccepts(ctx)
	go r.serveControls(ctx)

	for {
		conn, err := r.acceptIncoming(ctx)
		if err != nil {
			return fmt.Errorf("receiver: failed to accept connection: %w", err)
		}
		if !r.acquireConn() {
			r.rejectMax(conn)
			continue
		}
		first, err := readFirstFrame(conn)
		if err != nil {
			r.releaseConn()
			conn.Close()
			continue
		}
		if isJoinFrame(first) {
			go func(c transport.Framer, payload []byte) {
				defer r.releaseConn()
				defer c.Close()
				if err := r.dispatchFirstFrom(ctx, c, payload); err != nil && !errors.Is(err, errNoTransfer) {
					fmt.Fprintf(os.Stderr, "fetchy: connection error: %v\n", err)
				}
			}(conn, first)
			continue
		}
		go r.drainExtraJoins(ctx)
		defer r.releaseConn()
		defer conn.Close()
		return r.dispatchFirstFrom(ctx, conn, first)
	}
}

func (r *Receiver) serveControls(ctx context.Context) {
	if r.https == nil || r.pf == nil {
		return
	}
	for {
		ctrl, err := r.https.AcceptControl(ctx)
		if err != nil {
			return
		}
		var closer interface{ Close() error }
		if c, ok := ctrl.(interface{ Close() error }); ok {
			closer = c
		}
		if !r.acquireConn() {
			r.rejectMax(closer)
			continue
		}
		r.noteControl(+1)
		go func(ctrl pathfind.ControlConn, closer interface{ Close() error }) {
			defer r.releaseConn()
			defer r.noteControl(-1)
			if closer != nil {
				defer closer.Close()
			}
			_ = r.pf.ServeConn(ctx, ctrl)
		}(ctrl, closer)
	}
}

func (r *Receiver) noteControl(delta int) {
	r.sessMu.Lock()
	r.controls += delta
	if r.controls < 0 {
		r.controls = 0
	}
	dead := r.controls == 0
	var idle []*v2Session
	if dead {
		for _, s := range r.sessions {
			idle = append(idle, s)
		}
	}
	r.sessMu.Unlock()
	if !dead {
		return
	}
	for _, s := range idle {
		s.abandonOnControlLoss()
	}
}

func (r *Receiver) controlAlive() bool {
	if r == nil {
		return false
	}
	r.sessMu.Lock()
	defer r.sessMu.Unlock()
	return r.controls > 0
}

func (r *Receiver) startAccepts(ctx context.Context) {
	r.incoming = make(chan transport.Framer, 16)
	if r.https != nil {
		go func() {
			for {
				f, err := r.https.AcceptMux(ctx)
				if err != nil {
					return
				}
				select {
				case r.incoming <- f:
				case <-ctx.Done():
					f.Close()
					return
				}
			}
		}()
		go func() {
			for {
				f, err := r.https.AcceptData(ctx)
				if err != nil {
					return
				}
				select {
				case r.incoming <- f:
				case <-ctx.Done():
					f.Close()
					return
				}
			}
		}()
	}
	for _, ln := range r.dataLns {
		ln := ln
		go func() {
			for {
				f, err := ln.Accept()
				if err != nil {
					select {
					case <-ctx.Done():
						return
					default:
						if errors.Is(err, net.ErrClosed) {
							return
						}
						continue
					}
				}
				select {
				case r.incoming <- f:
				case <-ctx.Done():
					f.Close()
					return
				}
			}
		}()
	}
}

func (r *Receiver) acceptIncoming(ctx context.Context) (transport.Framer, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case f, ok := <-r.incoming:
		if !ok || f == nil {
			return nil, net.ErrClosed
		}
		return f, nil
	}
}

func (r *Receiver) drainExtraJoins(ctx context.Context) {
	for {
		f, err := r.acceptIncoming(ctx)
		if err != nil {
			return
		}
		if !r.acquireConn() {
			r.rejectMax(f)
			continue
		}
		go func(c transport.Framer) {
			defer r.releaseConn()
			if err := r.handleConnection(ctx, c); err != nil && !errors.Is(err, errNoTransfer) {
				fmt.Fprintf(os.Stderr, "fetchy: connection error: %v\n", err)
			}
		}(f)
	}
}

func readFirstFrame(conn transport.Framer) ([]byte, error) {
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	return conn.ReadMessageWithLimit(transport.MaxV2FrameSize)
}

func isJoinFrame(first []byte) bool {
	return len(first) > 0 && protocol.FrameType(first[0]) == protocol.FrameJoin
}

// handleConnection handles a single transfer connection.
func (r *Receiver) handleConnection(ctx context.Context, conn transport.Framer) error {
	defer conn.Close()
	first, err := readFirstFrame(conn)
	if err != nil {
		return errNoTransfer
	}
	return r.dispatchFirstFrom(ctx, conn, first)
}

func (r *Receiver) dispatchFirstFrom(ctx context.Context, conn transport.Framer, first []byte) error {
	if isJoinFrame(first) {
		return r.attachJoin(ctx, conn, first)
	}

	handshaker := protocol.NewHandshaker(conn)
	handshaker.HoldResponse()
	if r.config.DisableFinalVerify {
		handshaker.SetFeatures(nil)
	}
	clientID, sessionID, err := handshaker.ServerHandshakeFrom(first)
	if err != nil {
		return fmt.Errorf("handshake failed: %w", err)
	}
	_ = clientID
	if handshaker.Op() == "get" {
		return r.handleGet(ctx, conn, handshaker, sessionID)
	}
	if err := handshaker.SendAccept(nil); err != nil {
		return fmt.Errorf("handshake failed: %w", err)
	}
	maxConns := handshaker.MaxConnections()

	session := protocol.NewSession(sessionID, clientID, conn)

	m, err := r.receiveManifest(session)
	if err != nil {
		return fmt.Errorf("failed to receive manifest: %w", err)
	}

	authID := r.authenticatedID(conn)
	if r.config.KeyStore != nil && authID == "" {
		return fmt.Errorf("missing tenant id")
	}
	outDir := r.sessionOutputFor(authID, m)
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	writer := NewChunkWriter(outDir, m)
	defer writer.Finalize()

	if err := writer.CreateDirectories(); err != nil {
		return fmt.Errorf("failed to create directories: %w", err)
	}

	if r.config.OnStart != nil {
		files := 0
		for _, f := range m.Files {
			if !f.IsDir {
				files++
			}
		}
		r.config.OnStart(peer.Format(conn.RemoteAddr()), m.ID, authID, m.Case, files, m.TotalSize)
	}

	return r.receiveV2(ctx, conn, sessionID, maxConns, handshaker.Features(), m, writer, authID)
}

// ReceiveManifest is the exported control-path manifest read (getter).
func (r *Receiver) ReceiveManifest(session *protocol.Session) (*manifest.Manifest, error) {
	return r.receiveManifest(session)
}

// ReceiveOn writes one v2 transfer already handshaken on conn into OutputDir.
func (r *Receiver) ReceiveOn(ctx context.Context, conn transport.Framer, sessionID string, maxConns uint8, m *manifest.Manifest) error {
	if err := m.Validate(); err != nil {
		return fmt.Errorf("invalid manifest: %w", err)
	}
	if err := os.MkdirAll(r.config.OutputDir, 0755); err != nil {
		return err
	}
	writer := NewChunkWriter(r.config.OutputDir, m)
	defer writer.Finalize()
	if err := writer.CreateDirectories(); err != nil {
		return err
	}
	return r.receiveV2(ctx, conn, sessionID, maxConns, protocol.DataFeatures{}, m, writer, "")
}

// receiveManifest receives and validates the manifest from sender.
func (r *Receiver) receiveManifest(session *protocol.Session) (*manifest.Manifest, error) {
	if session != nil {
		if c := session.Conn(); c != nil {
			_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
		}
	}
	msg, err := session.ReceiveMessage()
	if err != nil {
		return nil, fmt.Errorf("failed to receive manifest message: %w", err)
	}

	if msg.Type != protocol.MsgManifest {
		return nil, fmt.Errorf("expected Manifest message, got type %d", msg.Type)
	}

	// Manifest payload is stored as json.RawMessage by Session
	rawJSON, ok := msg.Payload.(json.RawMessage)
	if !ok {
		return nil, fmt.Errorf("invalid manifest payload type")
	}

	m, err := manifest.FromJSON([]byte(rawJSON))
	if err != nil {
		return nil, fmt.Errorf("failed to parse manifest: %w", err)
	}

	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("invalid manifest: %w", err)
	}

	return m, nil
}
