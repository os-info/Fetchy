package relay

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
)

// SplitRelays splits a comma-separated --relay value into addresses,
// dropping blanks and duplicates, in the order given.
func SplitRelays(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, a := range strings.Split(s, ",") {
		a = strings.TrimSpace(a)
		if a == "" || seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
}

// MultiParkListener parks on several relays at once so a collector stays
// reachable when one relay or its uplink fails: a sender may come in through
// any of them, and each relay's ParkListener redials its own relay with
// backoff when its sockets drop. Accept returns the next sender from any
// relay. It fails only while EVERY relay is failing and none has ever
// accepted a park (wrong token, bad addresses); one relay being down is not
// an error.
type MultiParkListener struct {
	subs  []*ParkListener
	ready chan net.Conn
	errs  chan error
	done  chan struct{}

	startOnce sync.Once
	closeOnce sync.Once

	mu     sync.Mutex
	closed bool
	failed []error // last startup error per relay (nil = none yet)
}

// NewMultiParkListener builds one ParkListener per relay address, each with
// base's token and MaxPark.
func NewMultiParkListener(relays []string, base ParkConfig) (*MultiParkListener, error) {
	if len(relays) == 0 {
		return nil, fmt.Errorf("relay: park relay address required")
	}
	m := &MultiParkListener{
		ready:  make(chan net.Conn),
		errs:   make(chan error, 1),
		done:   make(chan struct{}),
		failed: make([]error, len(relays)),
	}
	for _, addr := range relays {
		cfg := base
		cfg.Relay = addr
		p, err := NewParkListener(cfg)
		if err != nil {
			for _, s := range m.subs {
				_ = s.Close()
			}
			return nil, fmt.Errorf("%s: %w", addr, err)
		}
		m.subs = append(m.subs, p)
	}
	return m, nil
}

// Accept waits for a sender spliced in by any relay.
func (m *MultiParkListener) Accept() (net.Conn, error) {
	if m.isClosed() {
		return nil, net.ErrClosed
	}
	m.startOnce.Do(func() {
		for i, s := range m.subs {
			go m.run(i, s)
		}
	})
	select {
	case c := <-m.ready:
		return c, nil
	case err := <-m.errs:
		return nil, err
	case <-m.done:
		return nil, net.ErrClosed
	}
}

func (m *MultiParkListener) run(i int, p *ParkListener) {
	for {
		c, err := p.Accept()
		if err == nil {
			select {
			case m.ready <- c:
			case <-m.done:
				_ = c.Close()
				return
			}
			continue
		}
		if errors.Is(err, net.ErrClosed) || m.isClosed() {
			return
		}
		// p keeps redialing on its own; record the failure and wait for
		// its next conn or error.
		m.mu.Lock()
		m.failed[i] = fmt.Errorf("%s: %w", p.addr, err)
		all := true
		var errs []error
		for k, s := range m.subs {
			if m.failed[k] == nil || s.everParked() {
				all = false
				break
			}
			errs = append(errs, m.failed[k])
		}
		m.mu.Unlock()
		if all {
			select {
			case m.errs <- fmt.Errorf("relay: every relay failed: %w", errors.Join(errs...)):
			default:
			}
		}
	}
}

func (m *MultiParkListener) isClosed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closed
}

// Close stops parking on every relay.
func (m *MultiParkListener) Close() error {
	m.closeOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		m.mu.Unlock()
		close(m.done)
		for _, s := range m.subs {
			_ = s.Close()
		}
	})
	return nil
}

// Addr lists the relays.
func (m *MultiParkListener) Addr() net.Addr {
	addrs := make([]string, len(m.subs))
	for i, s := range m.subs {
		addrs[i] = s.addr
	}
	return parkAddr{s: strings.Join(addrs, ",")}
}
