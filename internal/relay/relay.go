package relay

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/os-info/Fetchy/internal/relaytoken"
	"github.com/os-info/Fetchy/internal/transport"
)

// Config is the public rendezvous process.
type Config struct {
	ListenTCP []int // empty ⇒ 443,80; 0 binds 127.0.0.1:0 (tests)
	Tokens    *relaytoken.Store
	MaxConns  int
}

// Relay accepts sender TCP and collector park TLS on the same ports.
type Relay struct {
	cfg    Config
	lns    []net.Listener
	addrs  []string
	sem    chan struct{}
	wg     sync.WaitGroup
	mu     sync.Mutex
	closed bool
	parks  map[relaytoken.TokenID]chan net.Conn
}

func New(cfg Config) (*Relay, error) {
	if cfg.Tokens == nil || cfg.Tokens.Len() == 0 {
		return nil, fmt.Errorf("relay: token-dir or token-file is required")
	}
	if len(cfg.ListenTCP) == 0 {
		cfg.ListenTCP = []int{443, 80}
	}
	n := cfg.MaxConns
	if n <= 0 {
		n = defaultMaxConns
	}
	if n > maxMaxConns {
		n = maxMaxConns
	}
	cfg.MaxConns = n
	return &Relay{
		cfg:   cfg,
		sem:   make(chan struct{}, n),
		parks: make(map[relaytoken.TokenID]chan net.Conn),
	}, nil
}

func (r *Relay) Start(ctx context.Context) error {
	if r == nil {
		return fmt.Errorf("relay: nil")
	}
	for _, port := range r.cfg.ListenTCP {
		addr := net.JoinHostPort("", strconv.Itoa(port))
		if port == 0 {
			addr = "127.0.0.1:0"
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			r.Close()
			return fmt.Errorf("relay: listen %s: %w", addr, err)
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

func (r *Relay) FirstAddr() string {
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

func (r *Relay) Bound() string {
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

// Parked is the number of queued reverse-connect sockets for slot (tests).
func (r *Relay) Parked(slot string) int {
	id, err := relaytoken.ParseID(slot)
	if err != nil {
		return 0
	}
	r.mu.Lock()
	ch := r.parks[id]
	r.mu.Unlock()
	return len(ch)
}

func (r *Relay) Close() error {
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
	var queued []net.Conn
	for _, ch := range r.parks {
		for {
			select {
			case c := <-ch:
				queued = append(queued, c)
			default:
				goto next
			}
		}
	next:
	}
	r.mu.Unlock()
	for _, ln := range lns {
		_ = ln.Close()
	}
	for _, c := range queued {
		_ = c.Close()
	}
	return nil
}

func (r *Relay) acceptLoop(ctx context.Context, ln net.Listener) {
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
		go func(c net.Conn) {
			defer r.wg.Done()
			defer func() { <-r.sem }()
			r.handle(ctx, c)
		}(c)
	}
}

func (r *Relay) handle(ctx context.Context, c net.Conn) {
	prepareTCP(c)
	h, rest, err := PeekHello(c, firstByteWait)
	if err != nil {
		_ = c.Close()
		return
	}
	if relaytoken.IsPark(h.ALPNs) {
		r.handlePark(rest, h)
		return
	}
	defer rest.Close()
	slot := relaytoken.SlotFromALPN(h.ALPNs)
	if slot == "" {
		slot = r.soleParkedSlot()
	}
	if slot == "" {
		return
	}
	park, err := r.popPark(ctx, slot)
	if err != nil {
		return
	}
	defer park.Close()
	prepareTCP(park)
	splice(ctx.Done(), rest, park, spliceIdle)
}

func (r *Relay) handlePark(c net.Conn, h Hello) {
	id, err := relaytoken.ParseID(h.ServerName)
	if err != nil {
		_ = c.Close()
		return
	}
	secret, ok := r.cfg.Tokens.Get(id)
	if !ok {
		_ = c.Close()
		return
	}
	cfg, err := transport.NewServerTLSConfig(secret)
	if err != nil {
		_ = c.Close()
		return
	}
	cfg.NextProtos = []string{relaytoken.ALPNPark}
	srv := tls.Server(c, cfg)
	if err := srv.Handshake(); err != nil {
		_ = c.Close()
		return
	}
	r.pushPark(id, srv)
}

func (r *Relay) parkChan(id relaytoken.TokenID) chan net.Conn {
	r.mu.Lock()
	defer r.mu.Unlock()
	ch := r.parks[id]
	if ch == nil {
		ch = make(chan net.Conn, r.cfg.MaxConns)
		r.parks[id] = ch
	}
	return ch
}

func (r *Relay) pushPark(id relaytoken.TokenID, c net.Conn) {
	ch := r.parkChan(id)
	select {
	case ch <- c:
	default:
		_ = c.Close()
	}
}

func (r *Relay) popPark(ctx context.Context, id relaytoken.TokenID) (net.Conn, error) {
	ch := r.parkChan(id)
	t := time.NewTimer(parkWait)
	defer t.Stop()
	select {
	case c := <-ch:
		return c, nil
	case <-t.C:
		return nil, fmt.Errorf("relay: no parked collector for %s", id)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *Relay) soleParkedSlot() relaytoken.TokenID {
	r.mu.Lock()
	defer r.mu.Unlock()
	var found relaytoken.TokenID
	n := 0
	for id, ch := range r.parks {
		if len(ch) == 0 {
			continue
		}
		n++
		found = id
	}
	if n != 1 {
		return ""
	}
	return found
}
