package transport

import (
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/os-info/Fetchy/internal/pathfind"
)

// Conn wraps a TLS connection with helper methods for Fetchy protocol.
type Conn struct {
	conn    *tls.Conn
	writeMu sync.Mutex // SECURITY: Protects concurrent writes (M5 — MEDIUM).
}

// NewConn creates a new Conn wrapper around a TLS connection.
func NewConn(tlsConn *tls.Conn) *Conn {
	return &Conn{conn: tlsConn}
}

// Close closes the underlying TLS connection.
func (c *Conn) Close() error {
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// RemoteAddr returns the remote network address.
func (c *Conn) RemoteAddr() net.Addr {
	if c.conn == nil {
		return nil
	}
	return c.conn.RemoteAddr()
}

// LocalAddr returns the local network address.
func (c *Conn) LocalAddr() net.Addr {
	if c.conn == nil {
		return nil
	}
	return c.conn.LocalAddr()
}

// SetDeadline sets the read and write deadlines.
func (c *Conn) SetDeadline(t time.Time) error {
	if c.conn == nil {
		return fmt.Errorf("connection is nil")
	}
	return c.conn.SetDeadline(t)
}

// SetReadDeadline sets the read deadline.
func (c *Conn) SetReadDeadline(t time.Time) error {
	if c.conn == nil {
		return fmt.Errorf("connection is nil")
	}
	return c.conn.SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	if c.conn == nil {
		return fmt.Errorf("connection is nil")
	}
	return c.conn.SetWriteDeadline(t)
}

// TLSConn returns the underlying TLS connection for advanced use cases.
func (c *Conn) TLSConn() *tls.Conn {
	return c.conn
}

// ConnectionState returns the TLS connection state.
func (c *Conn) ConnectionState() tls.ConnectionState {
	if c.conn == nil {
		return tls.ConnectionState{}
	}
	return c.conn.ConnectionState()
}

// Listener wraps a TLS listener with PSK support.
type Listener struct {
	listener net.Listener
	config   *tls.Config
}

// NewServerListener creates a TLS listener that accepts connections using PSK authentication.
func NewServerListener(address string, psk []byte) (*Listener, error) {
	config, err := NewServerTLSConfig(psk)
	if err != nil {
		return nil, fmt.Errorf("failed to create TLS config: %w", err)
	}
	return NewServerListenerWithConfig(address, config)
}

// NewServerListenerWithConfig listens with a pre-built TLS config (single PSK or SNI store).
func NewServerListenerWithConfig(address string, config *tls.Config) (*Listener, error) {
	if config == nil {
		return nil, fmt.Errorf("nil TLS config")
	}

	tcpListener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("failed to create TCP listener: %w", err)
	}

	return &Listener{
		listener: tcpListener,
		config:   config,
	}, nil
}

// Accept waits for and returns the next connection.
func (l *Listener) Accept() (Framer, error) {
	tcpConn, err := l.listener.Accept()
	if err != nil {
		return nil, fmt.Errorf("failed to accept TCP connection: %w", err)
	}

	setTCPKeepalive(tcpConn)
	// SECURITY: Set handshake timeout to prevent slowloris attacks (H1 — HIGH).
	_ = tcpConn.SetDeadline(time.Now().Add(acceptHandshakeTimeout))

	tlsConn := tls.Server(tcpConn, l.config)

	// Perform TLS handshake
	if err := tlsConn.Handshake(); err != nil {
		tcpConn.Close()
		return nil, pathfind.ExplainTLSHandshake(err)
	}

	// Dedicated data: do not pin a 120s absolute SetDeadline. v2 refreshes
	// only SetReadDeadline (180s); a leftover write deadline kills long transfers.
	_ = tcpConn.SetDeadline(time.Time{})

	return NewConn(tlsConn), nil
}

func setTCPKeepalive(c net.Conn) {
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tcp.SetKeepAlive(true)
	_ = tcp.SetKeepAlivePeriod(tcpKeepAlivePeriod)
}

// Close closes the listener.
func (l *Listener) Close() error {
	return l.listener.Close()
}

// Addr returns the listener's network address.
func (l *Listener) Addr() net.Addr {
	return l.listener.Addr()
}

// Connect creates a client TLS connection to the specified address using PSK authentication.
func Connect(address string, psk []byte) (*Conn, error) {
	return ConnectSNI(address, psk, "")
}

func ConnectSNI(address string, psk []byte, serverName string) (*Conn, error) {
	return connectTLS(address, psk, 30*time.Second, nil, serverName)
}

// ConnectWithTimeout creates a client TLS connection with a custom timeout.
func ConnectWithTimeout(address string, psk []byte, timeout time.Duration) (*Conn, error) {
	return connectTLS(address, psk, timeout, nil, "")
}

func connectTLS(address string, psk []byte, timeout time.Duration, nextProtos []string, serverName string) (*Conn, error) {
	if timeout <= 0 {
		return nil, fmt.Errorf("failed to connect: timeout exceeded")
	}
	config, err := NewClientTLSConfig(psk, serverName)
	if err != nil {
		return nil, fmt.Errorf("failed to create TLS config: %w", err)
	}
	if len(nextProtos) > 0 {
		config = config.Clone()
		config.NextProtos = append([]string(nil), nextProtos...)
	}

	dialer := &net.Dialer{Timeout: timeout}
	tcpConn, err := dialer.Dial("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("failed to connect: %w", err)
	}

	tlsConn := tls.Client(tcpConn, config)
	tlsConn.SetDeadline(time.Now().Add(timeout))
	if err := tlsConn.Handshake(); err != nil {
		tcpConn.Close()
		return nil, pathfind.ExplainTLSHandshake(err)
	}
	tlsConn.SetDeadline(time.Time{})
	return NewConn(tlsConn), nil
}

// NewServerListenerOn wraps an existing TCP listener with PSK TLS.
func NewServerListenerOn(ln net.Listener, psk []byte) (*Listener, error) {
	config, err := NewServerTLSConfig(psk)
	if err != nil {
		return nil, fmt.Errorf("failed to create TLS config: %w", err)
	}
	return NewServerListenerOnConfig(ln, config)
}

func NewServerListenerOnConfig(ln net.Listener, config *tls.Config) (*Listener, error) {
	if config == nil {
		return nil, fmt.Errorf("nil TLS config")
	}
	return &Listener{listener: ln, config: config}, nil
}
