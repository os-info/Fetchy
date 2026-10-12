package receiver

import (
	"fmt"
	"strconv"
	"strings"
)

// ListenSpec is a bind profile: TCP ports and UDP (QUIC) ports.
type ListenSpec struct {
	TCP []int // e.g. 443, 80
	UDP []int // e.g. 443 → QUIC
}

// ParseListenSpec parses "tcp/443,tcp/80,udp/443".
func ParseListenSpec(s string) (ListenSpec, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return ListenSpec{}, fmt.Errorf("receiver: empty listen spec")
	}
	var spec ListenSpec
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return ListenSpec{}, fmt.Errorf("receiver: empty listen entry")
		}
		proto, portStr, ok := strings.Cut(part, "/")
		if !ok {
			return ListenSpec{}, fmt.Errorf("receiver: invalid listen spec %q", part)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return ListenSpec{}, fmt.Errorf("receiver: invalid port in %q", part)
		}
		switch strings.ToLower(proto) {
		case "tcp":
			spec.TCP = append(spec.TCP, port)
		case "udp":
			spec.UDP = append(spec.UDP, port)
		default:
			return ListenSpec{}, fmt.Errorf("receiver: unknown proto %q", proto)
		}
	}
	return spec, nil
}

func (s ListenSpec) empty() bool {
	return len(s.TCP) == 0 && len(s.UDP) == 0
}
