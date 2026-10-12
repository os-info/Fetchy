package relay

import (
	"net"
	"time"
)

const (
	defaultMaxConns = 256
	maxMaxConns     = 4096
	dialTimeout     = 30 * time.Second
	firstByteWait   = 30 * time.Second
	spliceIdle      = 60 * time.Second
	maxSession      = 24 * time.Hour
	parkWait        = 30 * time.Second
)

func splice(ctxDone <-chan struct{}, a, b net.Conn, idle time.Duration) {
	until := time.Now().Add(maxSession)
	done := make(chan struct{})
	go func() {
		spliceCopy(b, a, idle, until)
		closeWrite(b)
		close(done)
	}()
	spliceCopy(a, b, idle, until)
	closeWrite(a)
	select {
	case <-done:
	case <-ctxDone:
	}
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

func closeWrite(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
		return
	}
	_ = c.Close()
}

func prepareTCP(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(30 * time.Second)
		_ = tcp.SetNoDelay(true)
	}
}
