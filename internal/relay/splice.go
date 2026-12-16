package relay

import (
	"net"
	"time"

	"github.com/os-info/Fetchy/internal/netsplice"
)

const (
	defaultMaxConns = 256
	maxMaxConns     = 4096
	dialTimeout     = 30 * time.Second
	firstByteWait   = 30 * time.Second
	// spliceIdle closes a relayed session after this long with no byte in
	// either direction. It must stay at least 3x the sender keepalive
	// (sender.DefaultKeepalive, 120 s) so an idle extra data connection
	// that only carries keepalives is never dropped by the relay; the
	// endpoints' own idle timeouts decide when a connection is dead. Set
	// explicitly, not derived from the sender constant: one relay serves
	// clients of every version, and a newer client lowering its keepalive
	// must not shorten the limit for older ones. TestSpliceIdleCoversKeepalive
	// guards the relation.
	spliceIdle = 6 * time.Minute
	maxSession = 24 * time.Hour
	parkWait   = 30 * time.Second
)

// splice relays a <-> b until both directions reach EOF (each EOF is passed
// on as a half-close), a read or write fails, no byte moves in either
// direction for idle, the 24 h session cap passes, or ctxDone closes. It
// returns the bytes copied a->b and b->a, replayed prefix bytes included.
// The copy loop is netsplice.Run, shared with the redirector.
func splice(ctxDone <-chan struct{}, a, b net.Conn, idle time.Duration) (aToB, bToA int64) {
	return spliceUntil(ctxDone, a, b, idle, time.Now().Add(maxSession))
}

func spliceUntil(ctxDone <-chan struct{}, a, b net.Conn, idle time.Duration, until time.Time) (aToB, bToA int64) {
	rawA, prefixA := unwrapPrefix(a)
	rawB, prefixB := unwrapPrefix(b)
	return netsplice.Run(ctxDone, rawA, prefixA, rawB, prefixB, idle, until)
}

func prepareTCP(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(30 * time.Second)
		_ = tcp.SetNoDelay(true)
	}
}

// parkHandshakeWait bounds the TLS handshake on a park connection (relay
// side and collector side). A var so tests can shorten it.
var parkHandshakeWait = 15 * time.Second

// parkRetryBase is the first collector redial wait after a failed park.
var parkRetryBase = time.Second

// parkProbeWait is how long popPark waits to tell a live idle park from a
// closed one.
var parkProbeWait = 5 * time.Millisecond
