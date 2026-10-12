package relay

import (
	"crypto/tls"
	"fmt"
	"net"
	"sync"

	"github.com/os-info/Fetchy/internal/pathfind"
	"github.com/os-info/Fetchy/internal/relaytoken"
	"github.com/os-info/Fetchy/internal/transport"
)

// ParkConfig is the collector reverse-connect identity.
type ParkConfig struct {
	Relay   string // host or host:port
	Token   relaytoken.Token
	MaxPark int // 0 ⇒ 16, cap 256
}

// ParkListener dials the relay and parks token-TLS sockets. Accept returns
// the inner conn after park TLS (Fetchy TLS is applied by the caller).
type ParkListener struct {
	cfg    ParkConfig
	addr   string
	sem    chan struct{}
	mu     sync.Mutex
	closed bool
}

func NewParkListener(cfg ParkConfig) (*ParkListener, error) {
	if cfg.Token.ID == "" || len(cfg.Token.Secret) < 16 {
		return nil, fmt.Errorf("relay: park token required")
	}
	if cfg.Relay == "" {
		return nil, fmt.Errorf("relay: park relay address required")
	}
	ep, err := pathfind.ParseEndpoint(cfg.Relay)
	if err != nil {
		return nil, fmt.Errorf("relay: park address: %w", err)
	}
	n := cfg.MaxPark
	if n <= 0 {
		n = 16
	}
	if n > 256 {
		n = 256
	}
	addr := ep.DialAddr(443)
	if ep.Pinned {
		addr = ep.DialAddr(ep.Port)
	}
	return &ParkListener{
		cfg:  cfg,
		addr: addr,
		sem:  make(chan struct{}, n),
	}, nil
}

func (p *ParkListener) Accept() (net.Conn, error) {
	if p == nil {
		return nil, fmt.Errorf("relay: nil park listener")
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, net.ErrClosed
	}
	p.mu.Unlock()

	p.sem <- struct{}{}
	raw, err := (&net.Dialer{Timeout: dialTimeout}).Dial("tcp", p.addr)
	if err != nil {
		<-p.sem
		return nil, fmt.Errorf("relay: park dial: %w", err)
	}
	prepareTCP(raw)
	tlsCfg, err := transport.NewClientTLSConfig(p.cfg.Token.Secret, string(p.cfg.Token.ID))
	if err != nil {
		raw.Close()
		<-p.sem
		return nil, err
	}
	tlsCfg.NextProtos = []string{relaytoken.ALPNPark}
	tlsCfg.MinVersion = tls.VersionTLS13
	conn := tls.Client(raw, tlsCfg)
	if err := conn.Handshake(); err != nil {
		raw.Close()
		<-p.sem
		return nil, fmt.Errorf("relay: park handshake: %w", err)
	}
	return &parkConn{Conn: conn, release: func() { <-p.sem }}, nil
}

func (p *ParkListener) Close() error {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	return nil
}

func (p *ParkListener) Addr() net.Addr {
	return parkAddr{s: p.addr}
}

type parkConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *parkConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

type parkAddr struct{ s string }

func (a parkAddr) Network() string { return "tcp" }
func (a parkAddr) String() string  { return a.s }
