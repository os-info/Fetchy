package pathfind

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// ReachError is a dial/handshake failure with a human-readable reason.
type ReachError struct {
	Addr  string
	Class Class
	Err   error
}

func (e *ReachError) Error() string {
	if e == nil || e.Err == nil {
		return "pathfind: unreachable"
	}
	return fmt.Sprintf("%s\n  %s\n  detail: %v", e.headline(), e.hint(), e.Err)
}

func (e *ReachError) Unwrap() error { return e.Err }

func (e *ReachError) headline() string {
	switch e.Class {
	case ClassRefused:
		return fmt.Sprintf("cannot reach %s (connection refused)", e.Addr)
	case ClassWrongPeer:
		return fmt.Sprintf("cannot use %s as a Fetchy control port", e.Addr)
	default:
		return fmt.Sprintf("cannot reach %s (timed out or filtered)", e.Addr)
	}
}

func (e *ReachError) hint() string {
	port := UnprivilegedControlPort
	if _, p, err := splitHostPortSafe(e.Addr); err == nil && p > 0 {
		port = p
	}
	switch e.Class {
	case ClassRefused:
		return fmt.Sprintf("Nothing is listening. Start `fetchy receive` on that host, or pass --to host:%d if receive bound the unprivileged fallback.", UnprivilegedControlPort)
	case ClassWrongPeer:
		return fmt.Sprintf("Something answered, but it is not a Fetchy receiver with this key. A reverse proxy, ingress, or other HTTPS service may own this port, or the PSK does not match. If receive printed \"Senders: --to host:%d\", use that address.", UnprivilegedControlPort)
	default:
		return fmt.Sprintf("The host did not complete the connection in time. Check connectivity, firewall, and that fetchy receive is running (try --to host:%d if 443 is blocked).", port)
	}
}

func splitHostPortSafe(addr string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	p, err := strconv.Atoi(portStr)
	if err != nil {
		return host, 0, err
	}
	return host, p, nil
}

// ExplainReach wraps a control/data dial error with class, hint, and the original cause.
func ExplainReach(addr string, err error) error {
	if err == nil {
		return nil
	}
	return &ReachError{Addr: addr, Class: ClassifyDial(err), Err: err}
}

// ExplainTLSHandshake adds a hint when a receiver/sender TLS handshake fails.
func ExplainTLSHandshake(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, io.EOF) || strings.Contains(err.Error(), "EOF") {
		return fmt.Errorf("TLS handshake failed: peer closed the connection (not a Fetchy peer, wrong key, or a port probe): %w", err)
	}
	if ClassifyDial(err) == ClassWrongPeer {
		return fmt.Errorf("TLS handshake failed: peer is not a Fetchy receiver/sender with this key: %w", err)
	}
	return fmt.Errorf("TLS handshake failed: %w", err)
}
