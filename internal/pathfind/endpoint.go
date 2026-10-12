package pathfind

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

const (
	// UnprivilegedControlPort is the HTTPS control port used when 443 cannot
	// bind (no root / CAP_NET_BIND_SERVICE). Host-only send tries 443 first,
	// then this port. Not a scan: it is the documented default fallback.
	UnprivilegedControlPort = 9443
)

// Endpoint is a destination host, optionally pinned to a port.
// Unpinned endpoints have Port=0 and Pinned=false (pathfind decides the path).
type Endpoint struct {
	Host   string
	Port   int
	Pinned bool
}

// ParseEndpoint parses host, host:port, bare IPv6, or [v6]:port.
// Empty, whitespace-only, bare :port, and out-of-range ports are errors.
func ParseEndpoint(s string) (Endpoint, error) {
	if strings.TrimSpace(s) == "" {
		return Endpoint{}, fmt.Errorf("pathfind: empty endpoint")
	}
	if s != strings.TrimSpace(s) {
		return Endpoint{}, fmt.Errorf("pathfind: invalid endpoint %q", s)
	}

	// No colon: hostname or IPv4.
	if !strings.Contains(s, ":") {
		return Endpoint{Host: s, Port: 0, Pinned: false}, nil
	}

	// More than one colon and not bracketed: bare IPv6.
	if strings.Count(s, ":") > 1 && !strings.HasPrefix(s, "[") {
		return Endpoint{Host: s, Port: 0, Pinned: false}, nil
	}

	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return Endpoint{}, fmt.Errorf("pathfind: invalid endpoint %q: %w", s, err)
	}
	if host == "" {
		return Endpoint{}, fmt.Errorf("pathfind: missing host in %q", s)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return Endpoint{}, fmt.Errorf("pathfind: invalid port in %q: %w", s, err)
	}
	if port < 1 || port > 65535 {
		return Endpoint{}, fmt.Errorf("pathfind: port %d out of range", port)
	}
	return Endpoint{Host: host, Port: port, Pinned: true}, nil
}

// String formats a pinned endpoint as host:port (or [v6]:port) and unpinned as host.
func (e Endpoint) String() string {
	if e.Pinned {
		return net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	}
	return e.Host
}

// DialAddr returns host:port suitable for dialing, using the given port.
// Ports outside 1..65535 are skipped (empty string).
func (e Endpoint) DialAddr(port int) string {
	if port < 1 || port > 65535 {
		return ""
	}
	return net.JoinHostPort(e.Host, strconv.Itoa(port))
}
