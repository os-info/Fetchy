package transport

// x/net v0.59 marks http2.Server/Transport/ClientConn deprecated in favour of
// net/http's built-in HTTP/2 (Go 1.26). This mux drives HTTP/2 directly on an
// already-negotiated *tls.Conn (ServeConn / NewClientConn on a given conn),
// which net/http does not offer as a drop-in; the x/net types remain supported
// and receive security fixes. Migration is a separate change.
//lint:file-ignore SA1019 x/net/http2 conn-level API is intentional; see comment above

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"sync"
	"time"

	"github.com/os-info/Fetchy/internal/pathfind"
	"golang.org/x/net/http2"
)

const (
	httpsControlPath = "/session"
	httpsMuxPath     = "/mux"

	// httpsMuxCloseWait caps waiting for peer FIN before tearing the stream
	// down. Closing HTTP/2 or the H1 TCP conn with unread response bytes
	// RSTs and drops Complete, so Close FINs the write side then drains.
	httpsMuxCloseWait = 5 * time.Second

	acceptHandshakeTimeout = 30 * time.Second
	httpReadHeaderTimeout  = 10 * time.Second
	httpIdleTimeout        = 120 * time.Second
	httpWriteTimeout       = 120 * time.Second
	defaultAcceptCap       = 256
	tcpKeepAlivePeriod     = 30 * time.Second
)

// MuxOpener opens additional HTTPS mux data streams on an existing control session.
type MuxOpener interface {
	OpenMux(ctx context.Context) (Framer, error)
	HTTP2() bool
	Close() error
}

// HTTPSClient is the client side of an HTTPS control+mux session.
type HTTPSClient struct {
	ctrl   *httpsJSONConn
	open   func(ctx context.Context, path string) (*streamPair, error)
	http2  bool
	closer io.Closer
}

func (c *HTTPSClient) WriteJSON(v any) error { return c.ctrl.WriteJSON(v) }
func (c *HTTPSClient) ReadJSON(v any) error  { return c.ctrl.ReadJSON(v) }
func (c *HTTPSClient) HTTP2() bool           { return c.http2 }

func (c *HTTPSClient) OpenMux(ctx context.Context) (Framer, error) {
	sp, err := c.open(ctx, httpsMuxPath)
	if err != nil {
		return nil, err
	}
	return newHTTPSMuxFramer(sp), nil
}

func (c *HTTPSClient) Close() error {
	if c.closer != nil {
		return c.closer.Close()
	}
	return nil
}

// DialHTTPSControl dials TCP+TLS to addr with ALPN h2 (fallback http/1.1)
// and opens only the control stream. Mux data is opened later via OpenMux
// if pathfind Selects https mux.
func DialHTTPSControl(ctx context.Context, addr string, psk []byte) (*HTTPSClient, error) {
	return DialHTTPSControlSNI(ctx, addr, psk, "")
}

func DialHTTPSControlSNI(ctx context.Context, addr string, psk []byte, serverName string, extraALPN ...string) (*HTTPSClient, error) {
	return dialHTTPSClient(ctx, addr, psk, serverName, extraALPN)
}

// NewHTTPSControlClient dials control and one mux data Framer (mux unit tests).
func NewHTTPSControlClient(ctx context.Context, addr string, psk []byte) (pathfind.ControlConn, Framer, error) {
	cli, err := DialHTTPSControl(ctx, addr, psk)
	if err != nil {
		return nil, nil, err
	}
	mux, err := cli.OpenMux(ctx)
	if err != nil {
		cli.Close()
		return nil, nil, err
	}
	return cli, mux, nil
}

func dialHTTPSClient(ctx context.Context, addr string, psk []byte, serverName string, extraALPN []string) (*HTTPSClient, error) {
	tlsConn, err := dialControlTLS(ctx, addr, psk, serverName, extraALPN)
	if err != nil {
		return nil, err
	}
	switch tlsConn.ConnectionState().NegotiatedProtocol {
	case ALPNHTTP2:
		return newH2Client(ctx, tlsConn, addr)
	default:
		return newH1Client(ctx, tlsConn, addr, psk, serverName, extraALPN)
	}
}

func dialControlTLS(ctx context.Context, addr string, psk []byte, serverName string, extraALPN []string) (*tls.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cfg, err := NewClientTLSConfig(psk, serverName)
	if err != nil {
		return nil, err
	}
	cfg = cfg.Clone()
	cfg.NextProtos = append(append([]string{}, extraALPN...), ALPNHTTP2, ALPNHTTP11)

	timeout := 30 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		timeout = time.Until(deadline)
		if timeout <= 0 {
			return nil, context.DeadlineExceeded
		}
	}
	d := &net.Dialer{Timeout: timeout}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(raw, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return tlsConn, nil
}

func newH2Client(ctx context.Context, tlsConn *tls.Conn, addr string) (*HTTPSClient, error) {
	tr := &http2.Transport{}
	cc, err := tr.NewClientConn(tlsConn)
	if err != nil {
		tlsConn.Close()
		return nil, err
	}
	open := func(ctx context.Context, path string) (*streamPair, error) {
		return h2OpenStream(ctx, cc, addr, path)
	}
	ctrlPair, err := open(ctx, httpsControlPath)
	if err != nil {
		cc.Close()
		return nil, err
	}
	return &HTTPSClient{
		ctrl:   newJSONConn(ctrlPair),
		open:   open,
		http2:  true,
		closer: cc,
	}, nil
}

func h2OpenStream(ctx context.Context, cc *http2.ClientConn, addr, path string) (*streamPair, error) {
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+path, pr)
	if err != nil {
		pr.Close()
		pw.Close()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.ContentLength = -1

	errCh := make(chan error, 1)
	respCh := make(chan *http.Response, 1)
	go func() {
		resp, err := cc.RoundTrip(req)
		if err != nil {
			pr.Close()
			errCh <- err
			return
		}
		respCh <- resp
	}()
	select {
	case err := <-errCh:
		pw.Close()
		return nil, err
	case resp := <-respCh:
		if resp.StatusCode != http.StatusOK {
			pw.Close()
			resp.Body.Close()
			return nil, fmt.Errorf("https: status %d", resp.StatusCode)
		}
		return &streamPair{
			w: pw,
			r: resp.Body,
			closeFn: func() error {
				pw.Close()
				return resp.Body.Close()
			},
		}, nil
	case <-ctx.Done():
		pw.Close()
		return nil, ctx.Err()
	}
}

func newH1Client(ctx context.Context, tlsConn *tls.Conn, addr string, psk []byte, serverName string, extraALPN []string) (*HTTPSClient, error) {
	ctrlPair, err := h1OpenStream(tlsConn, addr, httpsControlPath)
	if err != nil {
		tlsConn.Close()
		return nil, err
	}
	open := func(ctx context.Context, path string) (*streamPair, error) {
		c, err := dialControlTLS(ctx, addr, psk, serverName, extraALPN)
		if err != nil {
			return nil, err
		}
		sp, err := h1OpenStream(c, addr, path)
		if err != nil {
			c.Close()
			return nil, err
		}
		return sp, nil
	}
	return &HTTPSClient{
		ctrl:   newJSONConn(ctrlPair),
		open:   open,
		http2:  false,
		closer: closerFunc(ctrlPair.Close),
	}, nil
}

func h1OpenStream(conn net.Conn, host, path string) (*streamPair, error) {
	req := "POST " + path + " HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"Content-Type: application/octet-stream\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("https: status %d", resp.StatusCode)
	}
	cw := httputil.NewChunkedWriter(conn)
	return &streamPair{
		w: cw,
		r: resp.Body,
		flush: func() {
			if f, ok := cw.(interface{ Flush() error }); ok {
				_ = f.Flush()
			}
		},
		closeFn: func() error {
			_ = cw.Close()
			return conn.Close()
		},
	}, nil
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// HTTPSControlServer accepts HTTPS control, mux data, and ALPN fetchy data
// on one TCP listener.
type HTTPSControlServer struct {
	ln     net.Listener
	tlsCfg *tls.Config
	mux    bool
	sem    chan struct{}

	ctrlCh chan pathfind.ControlConn
	muxCh  chan Framer
	dataCh chan Framer

	closed    chan struct{}
	closeOnce sync.Once
	initErr   error
}

// NewHTTPSControlServer starts accepting on ln. mux enables /mux data streams.
func NewHTTPSControlServer(ln net.Listener, psk []byte, mux bool) *HTTPSControlServer {
	cfg, err := NewServerTLSConfig(psk)
	if err != nil {
		s := &HTTPSControlServer{
			ln: ln, mux: mux,
			sem:    make(chan struct{}, defaultAcceptCap),
			ctrlCh: make(chan pathfind.ControlConn, 8),
			muxCh:  make(chan Framer, 16),
			dataCh: make(chan Framer, 16),
			closed: make(chan struct{}),
		}
		s.initErr = err
		return s
	}
	return NewHTTPSControlServerWithConfig(ln, cfg, mux)
}

func NewHTTPSControlServerWithConfig(ln net.Listener, cfg *tls.Config, mux bool) *HTTPSControlServer {
	s := &HTTPSControlServer{
		ln:     ln,
		mux:    mux,
		sem:    make(chan struct{}, defaultAcceptCap),
		ctrlCh: make(chan pathfind.ControlConn, 8),
		muxCh:  make(chan Framer, 16),
		dataCh: make(chan Framer, 16),
		closed: make(chan struct{}),
	}
	if cfg == nil {
		s.initErr = fmt.Errorf("nil TLS config")
		return s
	}
	s.tlsCfg = cfg
	go s.acceptLoop()
	return s
}

func (s *HTTPSControlServer) Addr() net.Addr { return s.ln.Addr() }

func (s *HTTPSControlServer) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.closed)
		if s.ln != nil {
			err = s.ln.Close()
		}
	})
	return err
}

func (s *HTTPSControlServer) AcceptControl(ctx context.Context) (pathfind.ControlConn, error) {
	if s.initErr != nil {
		return nil, s.initErr
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.closed:
		return nil, net.ErrClosed
	case c := <-s.ctrlCh:
		return c, nil
	}
}

func (s *HTTPSControlServer) AcceptMux(ctx context.Context) (Framer, error) {
	if s.initErr != nil {
		return nil, s.initErr
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.closed:
		return nil, net.ErrClosed
	case f := <-s.muxCh:
		return f, nil
	}
}

func (s *HTTPSControlServer) AcceptData(ctx context.Context) (Framer, error) {
	if s.initErr != nil {
		return nil, s.initErr
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.closed:
		return nil, net.ErrClosed
	case f := <-s.dataCh:
		return f, nil
	}
}

func (s *HTTPSControlServer) acceptLoop() {
	for {
		raw, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
				return
			}
		}
		select {
		case <-s.closed:
			raw.Close()
			return
		case s.sem <- struct{}{}:
		}
		go s.handleRaw(raw)
	}
}

func (s *HTTPSControlServer) handleRaw(raw net.Conn) {
	defer func() { <-s.sem }()
	setTCPKeepalive(raw)
	if err := raw.SetDeadline(time.Now().Add(acceptHandshakeTimeout)); err != nil {
		raw.Close()
		return
	}
	tlsConn := tls.Server(raw, s.tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		raw.Close()
		return
	}
	// Handshake timeout is done. Do not pin a 120s TCP SetDeadline: H1/H2
	// timeouts come from http.Server / http2.Server, and dedicated data
	// (ALPN fetchy) uses rolling v2 deadlines. A leftover write deadline
	// is not updated by SetReadDeadline and would kill long transfers.
	_ = raw.SetDeadline(time.Time{})
	switch tlsConn.ConnectionState().NegotiatedProtocol {
	case ALPNHTTP2:
		s.serveH2(tlsConn)
	case ALPNHTTP11:
		s.serveH1(tlsConn)
	default:
		select {
		case s.dataCh <- NewConn(tlsConn):
		case <-s.closed:
			tlsConn.Close()
		}
	}
}

func (s *HTTPSControlServer) serveH2(conn *tls.Conn) {
	h2s := &http2.Server{
		IdleTimeout:          httpIdleTimeout,
		MaxConcurrentStreams: 128,
	}
	h2s.ServeConn(conn, &http2.ServeConnOpts{
		Handler: s,
		Context: context.Background(),
	})
}

func (s *HTTPSControlServer) serveH1(conn *tls.Conn) {
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       httpIdleTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
	}
	_ = srv.Serve(&oneConnListener{ch: makeOnceConn(conn), addr: conn.LocalAddr()})
}

func (s *HTTPSControlServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Path {
	case httpsMuxPath:
		if !s.mux {
			http.NotFound(w, r)
			return
		}
	case httpsControlPath:
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	// All ResponseWriter Write/Flush stay on this goroutine (HTTP/2
	// handlerDone races if another goroutine writes the body).
	pr, pw := io.Pipe()
	sp := &streamPair{w: pw, r: r.Body, done: make(chan struct{})}
	sp.closeFn = func() error { return pw.Close() }
	switch r.URL.Path {
	case httpsMuxPath:
		fr := newHTTPSMuxFramer(sp)
		fr.remote = parseHTTPAddr(r.RemoteAddr)
		if r.TLS != nil {
			fr.serverName = r.TLS.ServerName
		}
		select {
		case s.muxCh <- fr:
		case <-r.Context().Done():
			pw.Close()
			return
		case <-s.closed:
			pw.Close()
			return
		}
	default:
		ctrl := newJSONConn(sp)
		select {
		case s.ctrlCh <- ctrl:
		case <-r.Context().Done():
			pw.Close()
			return
		case <-s.closed:
			pw.Close()
			return
		}
	}
	go func() {
		select {
		case <-s.closed:
		case <-r.Context().Done():
		}
		_ = pw.Close()
	}()
	buf := make([]byte, 32<<10)
	for {
		n, err := pr.Read(buf)
		if n > 0 {
			// nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter -- opaque tunnel bytes for the HTTPS mux, never rendered as HTML
			if _, werr := w.Write(buf[:n]); werr != nil {
				pw.CloseWithError(werr)
				return
			}
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

type oneConnListener struct {
	ch   chan net.Conn
	addr net.Addr
}

func makeOnceConn(c net.Conn) chan net.Conn {
	ch := make(chan net.Conn, 1)
	ch <- c
	return ch
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	c, ok := <-l.ch
	if !ok || c == nil {
		return nil, net.ErrClosed
	}
	return c, nil
}

func (l *oneConnListener) Close() error {
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return l.addr }

type streamPair struct {
	w        io.Writer
	r        io.Reader
	flush    func()
	closeFn  func() error
	done     chan struct{}
	doneOnce sync.Once
	ioMu     sync.Mutex // serializes HTTP/2 ResponseWriter Write/Flush vs handler return
}

func (p *streamPair) Close() error {
	p.ioMu.Lock()
	p.doneOnce.Do(func() {
		if p.done != nil {
			close(p.done)
		}
	})
	p.ioMu.Unlock()
	if p.closeFn != nil {
		return p.closeFn()
	}
	return nil
}

func (p *streamPair) flushLocked() {
	if p == nil || p.flush == nil {
		return
	}
	p.ioMu.Lock()
	defer p.ioMu.Unlock()
	p.flush()
}

func (p *streamPair) isDone() bool {
	if p == nil || p.done == nil {
		return false
	}
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

type httpsJSONConn struct {
	sp  *streamPair
	wmu sync.Mutex
}

func newJSONConn(sp *streamPair) *httpsJSONConn {
	return &httpsJSONConn{sp: sp}
}

func (c *httpsJSONConn) WriteJSON(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(data) > pathfind.MaxControlJSON {
		return fmt.Errorf("pathfind: control JSON exceeds 64 KiB")
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := writePrefixed(c.sp.w, data); err != nil {
		return err
	}
	c.sp.flushLocked()
	return nil
}

func (c *httpsJSONConn) ReadJSON(v any) error {
	buf, err := readPrefixed(c.sp.r, uint32(pathfind.MaxControlJSON))
	if err != nil {
		return err
	}
	return json.Unmarshal(buf, v)
}

func (c *httpsJSONConn) Close() error {
	if c.sp != nil {
		return c.sp.Close()
	}
	return nil
}

// HTTPSMuxFramer is a length-prefixed v2 Framer on an HTTPS mux stream.
type HTTPSMuxFramer struct {
	sp         *streamPair
	wmu        sync.Mutex
	remote     net.Addr
	closed     bool
	serverName string

	deadlineMu    sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
	readTimer     *time.Timer
	writeTimer    *time.Timer
}

func newHTTPSMuxFramer(sp *streamPair) *HTTPSMuxFramer {
	return &HTTPSMuxFramer{sp: sp, remote: staticAddr{net: "tcp", addr: "https-mux"}}
}

// ConnectionState exposes the TLS SNI from the HTTP request so multi-PSK
// receive can isolate <output>/<key-id>/ the same way dedicated TLS does.
func (f *HTTPSMuxFramer) ConnectionState() tls.ConnectionState {
	return tls.ConnectionState{ServerName: f.serverName}
}

func (f *HTTPSMuxFramer) WriteMessage(data []byte) error {
	if len(data) > MaxMessageSize {
		return ErrMessageTooLarge
	}
	if f.sp.isDone() {
		return net.ErrClosed
	}
	f.wmu.Lock()
	defer f.wmu.Unlock()
	if err := writePrefixed(f.sp.w, data); err != nil {
		return err
	}
	f.sp.flushLocked()
	return nil
}

func (f *HTTPSMuxFramer) ReadMessageWithLimit(max uint32) ([]byte, error) {
	return readPrefixed(f.sp.r, max)
}

func (f *HTTPSMuxFramer) Close() error {
	f.deadlineMu.Lock()
	if f.readTimer != nil {
		f.readTimer.Stop()
		f.readTimer = nil
	}
	if f.writeTimer != nil {
		f.writeTimer.Stop()
		f.writeTimer = nil
	}
	f.deadlineMu.Unlock()

	f.wmu.Lock()
	defer f.wmu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	if f.sp == nil {
		return nil
	}
	// FIN the request body first. Closing the HTTP/2 conn or H1 TCP
	// socket with unread response data RSTs and drops Complete.
	if cw, ok := f.sp.w.(io.Closer); ok {
		_ = cw.Close()
	}
	if f.sp.closeFn != nil {
		done := make(chan struct{})
		go func() {
			if f.sp.r != nil {
				_, _ = io.Copy(io.Discard, f.sp.r)
			}
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(httpsMuxCloseWait):
		}
	}
	return f.sp.Close()
}

func (f *HTTPSMuxFramer) SetReadDeadline(t time.Time) error {
	f.deadlineMu.Lock()
	defer f.deadlineMu.Unlock()
	f.readDeadline = t
	resetMuxTimer(&f.readTimer, t, f.abortIO)
	return nil
}

func (f *HTTPSMuxFramer) SetWriteDeadline(t time.Time) error {
	f.deadlineMu.Lock()
	defer f.deadlineMu.Unlock()
	f.writeDeadline = t
	resetMuxTimer(&f.writeTimer, t, f.abortIO)
	return nil
}

func (f *HTTPSMuxFramer) RemoteAddr() net.Addr { return f.remote }

func resetMuxTimer(timer **time.Timer, t time.Time, fire func()) {
	if *timer != nil {
		(*timer).Stop()
		*timer = nil
	}
	if t.IsZero() {
		return
	}
	d := time.Until(t)
	if d <= 0 {
		fire()
		return
	}
	*timer = time.AfterFunc(d, fire)
}

func (f *HTTPSMuxFramer) abortIO() {
	if f == nil || f.sp == nil {
		return
	}
	if c, ok := f.sp.r.(io.Closer); ok {
		_ = c.Close()
	}
	if c, ok := f.sp.w.(io.Closer); ok {
		_ = c.Close()
	}
	_ = f.sp.Close()
}

func writePrefixed(w io.Writer, data []byte) error {
	var hdr [LengthPrefixSize]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return fmt.Errorf("failed to write message length: %w", err)
	}
	if len(data) == 0 {
		return nil
	}
	_, err := w.Write(data)
	return err
}

func readPrefixed(r io.Reader, max uint32) ([]byte, error) {
	var hdr [LengthPrefixSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if err == io.EOF {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("failed to read message length: %w", err)
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > max {
		return nil, fmt.Errorf("message size %d exceeds limit of %d bytes", n, max)
	}
	if n == 0 {
		return []byte{}, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("failed to read message payload: %w", err)
	}
	return buf, nil
}

type staticAddr struct{ net, addr string }

func (a staticAddr) Network() string { return a.net }
func (a staticAddr) String() string  { return a.addr }

func parseHTTPAddr(s string) net.Addr {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return staticAddr{net: "tcp", addr: s}
	}
	return staticAddr{net: "tcp", addr: net.JoinHostPort(host, port)}
}

var (
	_ Framer               = (*HTTPSMuxFramer)(nil)
	_ pathfind.ControlConn = (*HTTPSClient)(nil)
	_ MuxOpener            = (*HTTPSClient)(nil)
	_ http.Handler         = (*HTTPSControlServer)(nil)
)
