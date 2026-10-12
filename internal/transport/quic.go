package transport

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// quicCloseWait is the cap on waiting for peer FIN before CONNECTION_CLOSE.
// The wait ends on EOF (peer FIN), not this duration, unless the peer is gone.
const quicCloseWait = 5 * time.Second

// QUICDialer dials a dedicated QUIC data backend (TLS 1.3 inside QUIC).
type QUICDialer struct {
	PSK        []byte
	ServerName string
}

// Dial opens one QUIC connection and a single bidirectional stream.
func (d QUICDialer) Dial(ctx context.Context, addr string) (Framer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cfg, err := NewClientTLSConfig(d.PSK, d.ServerName)
	if err != nil {
		return nil, fmt.Errorf("failed to create TLS config: %w", err)
	}
	cfg = cfg.Clone()
	cfg.NextProtos = []string{ALPNFetchy}

	conn, err := quic.DialAddr(ctx, addr, cfg, quicDialConfig(ctx))
	if err != nil {
		return nil, fmt.Errorf("QUIC handshake failed: %w", err)
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(0, "")
		return nil, fmt.Errorf("QUIC handshake failed: %w", err)
	}
	return newQUICFramer(conn, stream), nil
}

// Probe completes a QUIC+PSK handshake and closes without opening a stream.
// Pathfind uses this so a probe cannot occupy AcceptStream.
func (d QUICDialer) Probe(ctx context.Context, addr string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg, err := NewClientTLSConfig(d.PSK, d.ServerName)
	if err != nil {
		return fmt.Errorf("failed to create TLS config: %w", err)
	}
	cfg = cfg.Clone()
	cfg.NextProtos = []string{ALPNFetchy}
	conn, err := quic.DialAddr(ctx, addr, cfg, quicDialConfig(ctx))
	if err != nil {
		return fmt.Errorf("QUIC handshake failed: %w", err)
	}
	_ = conn.CloseWithError(0, "")
	return nil
}

// ListenQUIC binds a QUIC listener with PSK TLS (ALPN "fetchy").
func ListenQUIC(addr string, psk []byte) (Accepter, error) {
	cfg, err := NewServerTLSConfig(psk)
	if err != nil {
		return nil, fmt.Errorf("failed to create TLS config: %w", err)
	}
	return ListenQUICWithConfig(addr, cfg)
}

func ListenQUICWithConfig(addr string, cfg *tls.Config) (Accepter, error) {
	if cfg == nil {
		return nil, fmt.Errorf("nil TLS config")
	}
	cfg = cfg.Clone()
	cfg.NextProtos = []string{ALPNFetchy}

	qln, err := quic.ListenAddr(addr, cfg, &quic.Config{
		MaxIdleTimeout:        3 * time.Minute,
		MaxIncomingStreams:    1,
		MaxIncomingUniStreams: 0,
		KeepAlivePeriod:       30 * time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to listen QUIC: %w", err)
	}
	l := &quicListener{
		ln:     qln,
		ch:     make(chan Framer, 8),
		closed: make(chan struct{}),
	}
	go l.loop()
	return l, nil
}

func quicDialConfig(ctx context.Context) *quic.Config {
	handshake := 5 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		if d := time.Until(deadline); d > 0 && d < handshake {
			handshake = d
		}
	}
	return &quic.Config{
		HandshakeIdleTimeout:  handshake,
		MaxIdleTimeout:        3 * time.Minute,
		MaxIncomingStreams:    1,
		MaxIncomingUniStreams: 0,
		KeepAlivePeriod:       30 * time.Second,
	}
}

type quicListener struct {
	ln        *quic.Listener
	ch        chan Framer
	closed    chan struct{}
	closeOnce sync.Once
}

func (l *quicListener) loop() {
	for {
		conn, err := l.ln.Accept(context.Background())
		if err != nil {
			return
		}
		go l.handle(conn)
	}
}

func (l *quicListener) handle(conn *quic.Conn) {
	sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stream, err := conn.AcceptStream(sctx)
	if err != nil {
		_ = conn.CloseWithError(0, "")
		return
	}
	fr := newQUICFramer(conn, stream)
	select {
	case l.ch <- fr:
	case <-l.closed:
		_ = fr.Close()
	}
}

func (l *quicListener) Accept() (Framer, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case f, ok := <-l.ch:
		if !ok || f == nil {
			return nil, net.ErrClosed
		}
		return f, nil
	}
}

func (l *quicListener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.closed)
		err = l.ln.Close()
	})
	return err
}

func (l *quicListener) Addr() net.Addr {
	return l.ln.Addr()
}

// quicFramer is one bidirectional QUIC stream with the same 4-byte length prefix as TCP.
type quicFramer struct {
	conn    *quic.Conn
	stream  *quic.Stream
	writeMu sync.Mutex
	closed  bool
}

func newQUICFramer(conn *quic.Conn, stream *quic.Stream) *quicFramer {
	return &quicFramer{conn: conn, stream: stream}
}

func (f *quicFramer) WriteMessage(data []byte) error {
	if len(data) > MaxMessageSize {
		return ErrMessageTooLarge
	}
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	return writePrefixed(f.stream, data)
}

func (f *quicFramer) ReadMessageWithLimit(max uint32) ([]byte, error) {
	return readPrefixed(f.stream, max)
}

func (f *quicFramer) Close() error {
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	if f.stream == nil {
		if f.conn != nil {
			return f.conn.CloseWithError(0, "")
		}
		return nil
	}
	// FIN first. CONNECTION_CLOSE before the peer ACKs STREAM data drops
	// Complete. Wait for peer FIN (they Close after reading) then tear down.
	err := f.stream.Close()
	_ = f.stream.SetReadDeadline(time.Now().Add(quicCloseWait))
	_, _ = io.Copy(io.Discard, f.stream)
	if f.conn != nil {
		if cerr := f.conn.CloseWithError(0, ""); err == nil {
			err = cerr
		}
	}
	return err
}

func (f *quicFramer) SetReadDeadline(t time.Time) error {
	if f.stream == nil {
		return fmt.Errorf("connection is nil")
	}
	return f.stream.SetReadDeadline(t)
}

func (f *quicFramer) SetWriteDeadline(t time.Time) error {
	if f.stream == nil {
		return fmt.Errorf("connection is nil")
	}
	return f.stream.SetWriteDeadline(t)
}

func (f *quicFramer) RemoteAddr() net.Addr {
	if f.conn == nil {
		return nil
	}
	return f.conn.RemoteAddr()
}

func (f *quicFramer) ConnectionState() tls.ConnectionState {
	if f.conn == nil {
		return tls.ConnectionState{}
	}
	return f.conn.ConnectionState().TLS
}

var (
	_ Framer   = (*quicFramer)(nil)
	_ Dialer   = QUICDialer{}
	_ Accepter = (*quicListener)(nil)
)
