// Package peer formats remote endpoints for operator logs.
package peer

import (
	"context"
	"net"
	"strings"
	"time"
)

const lookupTimeout = 200 * time.Millisecond

var (
	lookupAddr = func(ctx context.Context, host string) ([]string, error) {
		return net.DefaultResolver.LookupAddr(ctx, host)
	}
	lookupIP = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return net.DefaultResolver.LookupIPAddr(ctx, host)
	}
)

// Format describes a connected peer: "host.example (1.2.3.4:443)" or "1.2.3.4:443".
func Format(addr net.Addr) string {
	if addr == nil {
		return "unknown"
	}
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	name := reverseName(host)
	if name != "" && !strings.EqualFold(name, host) {
		return name + " (" + net.JoinHostPort(host, port) + ")"
	}
	return net.JoinHostPort(host, port)
}

// DescribeHost turns a --to host into "name (ip)" when DNS answers quickly.
func DescribeHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return host
	}
	if ip := net.ParseIP(host); ip != nil {
		if name := reverseName(host); name != "" && !strings.EqualFold(name, host) {
			return name + " (" + host + ")"
		}
		return host
	}
	if ip := firstIP(host); ip != "" {
		return host + " (" + ip + ")"
	}
	return host
}

func reverseName(ip string) string {
	ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	defer cancel()
	names, err := lookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}

func firstIP(host string) string {
	ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	defer cancel()
	ips, err := lookupIP(ctx, host)
	if err != nil || len(ips) == 0 {
		return ""
	}
	return ips[0].IP.String()
}
