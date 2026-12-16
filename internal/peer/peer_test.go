package peer

import (
	"context"
	"net"
	"testing"
)

func TestFormat_Nil(t *testing.T) {
	if got := Format(nil); got != "unknown" {
		t.Fatalf("got %q", got)
	}
}

func TestFormat_IPAndName(t *testing.T) {
	oldAddr, oldIP := lookupAddr, lookupIP
	t.Cleanup(func() { lookupAddr, lookupIP = oldAddr, oldIP })
	lookupAddr = func(context.Context, string) ([]string, error) {
		return []string{"host.example.net."}, nil
	}
	got := Format(&net.TCPAddr{IP: net.ParseIP("100.64.0.11"), Port: 54321})
	want := "host.example.net (100.64.0.11:54321)"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestFormat_NoReverse(t *testing.T) {
	oldAddr := lookupAddr
	t.Cleanup(func() { lookupAddr = oldAddr })
	lookupAddr = func(context.Context, string) ([]string, error) {
		return nil, &net.DNSError{Err: "no name", IsNotFound: true}
	}
	got := Format(&net.TCPAddr{IP: net.ParseIP("192.0.2.8"), Port: 443})
	if got != "192.0.2.8:443" {
		t.Fatalf("got %q", got)
	}
}

func TestDescribeHost(t *testing.T) {
	oldAddr, oldIP := lookupAddr, lookupIP
	t.Cleanup(func() { lookupAddr, lookupIP = oldAddr, oldIP })
	lookupIP = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("100.64.0.10")}}, nil
	}
	if got := DescribeHost("nas-jump"); got != "nas-jump (100.64.0.10)" {
		t.Fatalf("name: %q", got)
	}
	lookupAddr = func(context.Context, string) ([]string, error) {
		return []string{"nas-jump."}, nil
	}
	if got := DescribeHost("100.64.0.10"); got != "nas-jump (100.64.0.10)" {
		t.Fatalf("ip: %q", got)
	}
}
