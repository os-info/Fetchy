package relay

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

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
//
// Up to MaxPark sockets are parked in the background. A parked socket is
// handed to Accept only once the relay has spliced a sender onto it (its
// first byte has arrived). Callers put a handshake deadline on accepted
// conns; before 1.4.6 Accept returned as soon as the park handshake was
// done, so an idle park died after that deadline (30 s in HTTPSControlServer)
// and the relay kept handing the dead socket to the next sender.
type ParkListener struct {
	cfg   ParkConfig
	addr  string
	sem   chan struct{}
	ready chan net.Conn
	errs  chan error
	done  chan struct{}

	startOnce sync.Once
	closeOnce sync.Once

	mu     sync.Mutex
	closed bool
	parked bool                   // at least one park handshake succeeded
	idle   map[*parkConn]struct{} // parked, waiting for a sender

	hsWait time.Duration // park handshake deadline (parkHandshakeWait)

	// afterHandshake, when set by a test, runs in park right after the park
	// TLS handshake succeeds and before the listener's closed flag is checked.
	afterHandshake func()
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
		cfg:   cfg,
		addr:  addr,
		sem:   make(chan struct{}, n),
		ready: make(chan net.Conn),
		errs:  make(chan error, 1),
		done:  make(chan struct{}),
		idle:  make(map[*parkConn]struct{}),

		hsWait: parkHandshakeWait,
	}, nil
}

// Accept waits for a sender spliced in by the relay. Until the first park
// succeeds, a dial or park-handshake failure is returned (wrong token, bad
// address). After that the listener redials with backoff on its own, so a
// relay restart or a dropped uplink does not stop the collector.
func (p *ParkListener) Accept() (net.Conn, error) {
	if p == nil {
		return nil, fmt.Errorf("relay: nil park listener")
	}
	if p.isClosed() {
		return nil, net.ErrClosed
	}
	p.startOnce.Do(func() {
		for i := 0; i < cap(p.sem); i++ {
			go p.parkLoop()
		}
	})
	select {
	case c := <-p.ready:
		return c, nil
	case err := <-p.errs:
		return nil, err
	case <-p.done:
		return nil, net.ErrClosed
	}
}

func (p *ParkListener) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

func (p *ParkListener) parkLoop() {
	fails := 0
	for {
		select {
		case p.sem <- struct{}{}:
		case <-p.done:
			return
		}
		if p.isClosed() {
			<-p.sem
			return
		}
		c, err := p.park()
		if err != nil {
			<-p.sem
			if p.isClosed() {
				return
			}
			p.mu.Lock()
			ever := p.parked
			p.mu.Unlock()
			if !ever {
				select {
				case p.errs <- err:
				default:
				}
			}
			fails++
			if !p.sleep(parkRetryWait(fails)) {
				return
			}
			continue
		}
		fails = 0
		// Block until the relay splices a sender onto this socket. TCP
		// keepalive (prepareTCP) surfaces a dead uplink here.
		if _, err := c.br.Peek(1); err != nil {
			p.untrack(c)
			_ = c.Close()
			continue
		}
		p.untrack(c)
		select {
		case p.ready <- c:
		case <-p.done:
			_ = c.Close()
			return
		}
	}
}

// park dials the relay and completes the token TLS handshake. The caller
// holds one sem slot. On success the returned conn owns it and releases it on
// Close. On error park has not released it: the caller still holds the slot
// and must release it exactly once.
func (p *ParkListener) park() (*parkConn, error) {
	raw, err := (&net.Dialer{Timeout: dialTimeout}).Dial("tcp", p.addr)
	if err != nil {
		return nil, fmt.Errorf("relay: park dial: %w", err)
	}
	prepareTCP(raw)
	tlsCfg, err := transport.NewClientTLSConfig(p.cfg.Token.Secret, string(p.cfg.Token.ID))
	if err != nil {
		raw.Close()
		return nil, err
	}
	tlsCfg.NextProtos = []string{relaytoken.ALPNPark}
	tlsCfg.MinVersion = tls.VersionTLS13
	conn := tls.Client(raw, tlsCfg)
	_ = raw.SetDeadline(time.Now().Add(p.hsWait))
	if err := conn.Handshake(); err != nil {
		raw.Close()
		return nil, fmt.Errorf("relay: park handshake: %w", err)
	}
	_ = raw.SetDeadline(time.Time{})
	if p.afterHandshake != nil {
		p.afterHandshake()
	}
	c := &parkConn{Conn: conn, br: bufio.NewReader(conn), release: func() { <-p.sem }}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		// Close the transport directly, not through parkConn.Close: that
		// would release the sem slot, and parkLoop releases it again for
		// every park error, draining a slot that belongs to another parked
		// conn (ParkListener.Close would then block on <-p.sem).
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	p.parked = true
	p.idle[c] = struct{}{}
	p.mu.Unlock()
	return c, nil
}

func (p *ParkListener) untrack(c *parkConn) {
	p.mu.Lock()
	delete(p.idle, c)
	p.mu.Unlock()
}

func (p *ParkListener) sleep(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-p.done:
		return false
	}
}

// parkRetryWait is the redial backoff after n consecutive park failures.
func parkRetryWait(n int) time.Duration {
	d := parkRetryBase
	for i := 1; i < n && d < 30*time.Second; i++ {
		d *= 2
	}
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d
}

// Close stops parking and closes every socket still waiting for a sender.
// Conns already returned by Accept belong to the caller.
func (p *ParkListener) Close() error {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		idle := make([]*parkConn, 0, len(p.idle))
		for c := range p.idle {
			idle = append(idle, c)
		}
		p.idle = map[*parkConn]struct{}{}
		p.mu.Unlock()
		close(p.done)
		for _, c := range idle {
			_ = c.Close()
		}
	})
	return nil
}

func (p *ParkListener) Addr() net.Addr {
	return parkAddr{s: p.addr}
}

type parkConn struct {
	net.Conn
	br      *bufio.Reader
	release func()
	once    sync.Once
}

func (c *parkConn) Read(b []byte) (int, error) { return c.br.Read(b) }

func (c *parkConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

type parkAddr struct{ s string }

func (a parkAddr) Network() string { return "tcp" }
func (a parkAddr) String() string  { return a.s }

// everParked reports whether a park handshake with this relay ever
// succeeded.
func (p *ParkListener) everParked() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.parked
}
