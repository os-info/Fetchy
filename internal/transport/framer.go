package transport

import (
	"context"
	"net"
	"time"
)

// Framer is the length-prefixed data-plane connection used after the JSON
// control phase. TCP+TLS *Conn, HTTPS mux, and QUIC implement it.
type Framer interface {
	WriteMessage([]byte) error
	ReadMessageWithLimit(max uint32) ([]byte, error)
	Close() error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
	RemoteAddr() net.Addr
}

// Dialer opens a framed connection to addr.
type Dialer interface {
	Dial(ctx context.Context, addr string) (Framer, error)
}

// Accepter accepts framed connections.
type Accepter interface {
	Accept() (Framer, error)
	Close() error
	Addr() net.Addr
}

// TCPDialer dials the existing TLS+PSK TCP backend.
type TCPDialer struct {
	PSK        []byte
	ServerName string
	NextProtos []string // optional ALPN; dedicated tcp/443 uses "fetchy"
}

// Dial connects with ConnectWithTimeout using ctx's deadline, or 30s if none.
// A deadline that is already expired returns immediately (Timeout 0 hangs).
func (d TCPDialer) Dial(ctx context.Context, addr string) (Framer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	timeout := 30 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		timeout = time.Until(deadline)
		if timeout <= 0 {
			return nil, context.DeadlineExceeded
		}
	}
	return connectTLS(addr, d.PSK, timeout, d.NextProtos, d.ServerName)
}

var (
	_ Framer   = (*Conn)(nil)
	_ Dialer   = TCPDialer{}
	_ Accepter = (*Listener)(nil)
)
