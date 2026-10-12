// Package redirect is an L4 listening-post: splice TCP from a front
// address to a backend collector without terminating TLS or holding a PSK.
package redirect

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/os-info/Fetchy/internal/pathfind"
	"github.com/os-info/Fetchy/internal/receiver"
)

const (
	defaultMaxConns   = 256
	maxMaxConns       = 4096
	dialTimeout       = 30 * time.Second
	firstByteWait     = 30 * time.Second
	spliceIdle        = 60 * time.Second
	maxSession        = 24 * time.Hour
	defaultListenSpec = "tcp/443,tcp/80"
)

// Config is operator-supplied front listen + backend collector.
type Config struct {
	Listen   receiver.ListenSpec // empty ⇒ tcp/443,tcp/80
	Backend  string              // host or host:port
	MaxConns int                 // 0 ⇒ 256
}

// Redirector accepts on the front and splices to the backend.
type Redirector struct {
	cfg     Config
	backend pathfind.Endpoint
	lns     []net.Listener
	addrs   []string
	sem     chan struct{}
	wg      sync.WaitGroup
	mu      sync.Mutex
	closed  bool
	active  map[net.Conn]struct{}
	idle    time.Duration // 0 ⇒ spliceIdle; tests may set a shorter idle
}

// New validates config. It does not bind until Start.
func New(cfg Config) (*Redirector, error) {
	if cfg.Backend == "" {
		return nil, fmt.Errorf("redirect: backend is required")
	}
	ep, err := pathfind.ParseEndpoint(cfg.Backend)
	if err != nil {
		return nil, fmt.Errorf("redirect: backend: %w", err)
	}
	if len(cfg.Listen.TCP) == 0 && len(cfg.Listen.UDP) == 0 {
		spec, err := receiver.ParseListenSpec(defaultListenSpec)
		if err != nil {
			return nil, err
		}
		cfg.Listen = spec
	}
	if len(cfg.Listen.UDP) > 0 {
		return nil, fmt.Errorf("redirect: UDP/QUIC splice is not implemented; use tcp/443,tcp/80")
	}
	if len(cfg.Listen.TCP) == 0 {
		return nil, fmt.Errorf("redirect: no TCP listen ports")
	}
	n := cfg.MaxConns
	if n <= 0 {
		n = defaultMaxConns
	}
	if n > maxMaxConns {
		n = maxMaxConns
	}
	cfg.MaxConns = n
	return &Redirector{
		cfg:     cfg,
		backend: ep,
		sem:     make(chan struct{}, n),
		active:  make(map[net.Conn]struct{}),
	}, nil
}

// Start binds front ports and splices until ctx is cancelled or Close.
func (r *Redirector) Start(ctx context.Context) error {
	if r == nil {
		return fmt.Errorf("redirect: nil")
	}
	for _, port := range r.cfg.Listen.TCP {
		addr := net.JoinHostPort("", strconv.Itoa(port))
		if port == 0 {
			addr = "127.0.0.1:0"
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			r.Close()
			return fmt.Errorf("redirect: listen %s: %w", addr, err)
		}
		if tcp, ok := ln.(*net.TCPListener); ok {
			_ = tcp.SetDeadline(time.Time{})
		}
		r.mu.Lock()
		r.lns = append(r.lns, ln)
		r.addrs = append(r.addrs, ln.Addr().String())
		r.mu.Unlock()
		r.wg.Add(1)
		go r.acceptLoop(ctx, ln)
	}
	<-ctx.Done()
	r.Close()
	r.wg.Wait()
	return ctx.Err()
}

// FirstAddr is the first bound TCP address (tests).
func (r *Redirector) FirstAddr() string {
	if r == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.addrs) == 0 {
		return ""
	}
	return r.addrs[0]
}

// Bound lists bound front addresses.
func (r *Redirector) Bound() string {
	if r == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.addrs) == 0 {
		return "(not listening)"
	}
	out := r.addrs[0]
	for i := 1; i < len(r.addrs); i++ {
		out += "," + r.addrs[i]
	}
	return out
}

// Close stops listeners. In-flight splices finish or die with the conns.
func (r *Redirector) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	lns := r.lns
	var live []net.Conn
	for c := range r.active {
		live = append(live, c)
	}
	r.mu.Unlock()
	var first error
	for _, ln := range lns {
		if err := ln.Close(); err != nil && first == nil {
			first = err
		}
	}
	for _, c := range live {
		_ = c.Close()
	}
	return first
}

func (r *Redirector) acceptLoop(ctx context.Context, ln net.Listener) {
	defer r.wg.Done()
	for {
		if ctx.Err() != nil {
			return
		}
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				r.mu.Lock()
				done := r.closed
				r.mu.Unlock()
				if done {
					return
				}
				continue
			}
		}
		select {
		case r.sem <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		r.wg.Add(1)
		go func(front net.Conn) {
			defer r.wg.Done()
			defer func() { <-r.sem }()
			r.splice(ctx, front)
		}(c)
	}
}

func (r *Redirector) backendAddr(front net.Conn) string {
	if r.backend.Pinned {
		return r.backend.DialAddr(r.backend.Port)
	}
	_, port, err := net.SplitHostPort(front.LocalAddr().String())
	if err != nil {
		return r.backend.DialAddr(443)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return r.backend.DialAddr(443)
	}
	return r.backend.DialAddr(p)
}

func (r *Redirector) splice(ctx context.Context, front net.Conn) {
	defer front.Close()
	r.track(front, true)
	defer r.track(front, false)
	if tcp, ok := front.(*net.TCPConn); ok {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(30 * time.Second)
		_ = tcp.SetNoDelay(true)
	}
	// Do not dial the collector until the client sends a byte (ClientHello).
	_ = front.SetReadDeadline(time.Now().Add(firstByteWait))
	peek := make([]byte, 1)
	n, err := front.Read(peek)
	if err != nil || n != 1 {
		return
	}

	d := net.Dialer{Timeout: dialTimeout}
	back, err := d.DialContext(ctx, "tcp", r.backendAddr(front))
	if err != nil {
		return
	}
	defer back.Close()
	r.track(back, true)
	defer r.track(back, false)
	if tcp, ok := back.(*net.TCPConn); ok {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(30 * time.Second)
		_ = tcp.SetNoDelay(true)
	}
	idle := r.spliceIdleTimeout()
	_ = back.SetWriteDeadline(time.Now().Add(idle))
	if _, err := back.Write(peek); err != nil {
		return
	}

	until := time.Now().Add(maxSession)
	done := make(chan struct{})
	go func() {
		spliceCopy(back, front, idle, until)
		closeWrite(back)
		close(done)
	}()
	spliceCopy(front, back, idle, until)
	closeWrite(front)
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (r *Redirector) spliceIdleTimeout() time.Duration {
	if r != nil && r.idle > 0 {
		return r.idle
	}
	return spliceIdle
}

func spliceCopy(dst, src net.Conn, idle time.Duration, until time.Time) {
	buf := make([]byte, 32*1024)
	for {
		remain := time.Until(until)
		if remain <= 0 {
			return
		}
		d := idle
		if remain < d {
			d = remain
		}
		_ = src.SetReadDeadline(time.Now().Add(d))
		n, err := src.Read(buf)
		if n > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(idle))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (r *Redirector) track(c net.Conn, add bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active == nil {
		return
	}
	if add {
		r.active[c] = struct{}{}
		return
	}
	delete(r.active, c)
}

func closeWrite(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
		return
	}
	_ = c.Close()
}
