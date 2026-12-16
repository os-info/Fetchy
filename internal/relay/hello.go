package relay

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	maxHelloRecord = 16 * 1024
	tlsHandshake   = 0x16
	tlsClientHello = 0x01
	extSNI         = 0x0000
	extALPN        = 0x0010
	sniHostName    = 0
)

// Hello is the routing fields from a TLS ClientHello.
type Hello struct {
	ServerName string
	ALPNs      []string
}

// prefixConn replays the peeked ClientHello bytes, then reads the raw conn.
// splice unwraps it (unwrapPrefix) so io.Copy sees the raw *net.TCPConn.
type prefixConn struct {
	net.Conn
	peeked []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.peeked) > 0 {
		n := copy(p, c.peeked)
		c.peeked = c.peeked[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// unwrapPrefix returns the raw conn under c and the bytes c still has to
// replay. The caller must deliver the prefix before reading raw.
func unwrapPrefix(c net.Conn) (raw net.Conn, prefix []byte) {
	if pc, ok := c.(*prefixConn); ok {
		prefix, pc.peeked = pc.peeked, nil
		return pc.Conn, prefix
	}
	return c, nil
}

// PeekHello reads one TLS record and returns SNI + ALPN. rest replays those bytes.
func PeekHello(c net.Conn, timeout time.Duration) (Hello, net.Conn, error) {
	var h Hello
	if c == nil {
		return h, nil, fmt.Errorf("relay: nil conn")
	}
	if timeout > 0 {
		_ = c.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	}

	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return h, nil, fmt.Errorf("relay: hello header: %w", err)
	}
	if hdr[0] != tlsHandshake {
		return h, nil, fmt.Errorf("relay: not TLS handshake (type %d)", hdr[0])
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	if n < 4 || n > maxHelloRecord {
		return h, nil, fmt.Errorf("relay: hello length %d", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c, body); err != nil {
		return h, nil, fmt.Errorf("relay: hello body: %w", err)
	}
	h, err := parseClientHello(body)
	if err != nil {
		return Hello{}, nil, err
	}
	peeked := append(append([]byte{}, hdr...), body...)
	return h, &prefixConn{Conn: c, peeked: peeked}, nil
}

func parseClientHello(body []byte) (Hello, error) {
	var h Hello
	if len(body) < 4 || body[0] != tlsClientHello {
		return h, fmt.Errorf("relay: not ClientHello")
	}
	hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	if hsLen+4 > len(body) {
		return h, fmt.Errorf("relay: truncated ClientHello")
	}
	p := body[4 : 4+hsLen]
	if len(p) < 34 {
		return h, fmt.Errorf("relay: short ClientHello")
	}
	p = p[2+32:] // version + random
	if len(p) < 1 {
		return h, fmt.Errorf("relay: short session id")
	}
	sidLen := int(p[0])
	p = p[1:]
	if len(p) < sidLen+2 {
		return h, fmt.Errorf("relay: truncated session id")
	}
	p = p[sidLen:]
	csLen := int(binary.BigEndian.Uint16(p[:2]))
	p = p[2:]
	if csLen%2 != 0 || len(p) < csLen+1 {
		return h, fmt.Errorf("relay: truncated cipher suites")
	}
	p = p[csLen:]
	compLen := int(p[0])
	p = p[1:]
	if len(p) < compLen {
		return h, fmt.Errorf("relay: truncated compression")
	}
	p = p[compLen:]
	if len(p) == 0 {
		return h, nil
	}
	if len(p) < 2 {
		return h, fmt.Errorf("relay: truncated extensions length")
	}
	extLen := int(binary.BigEndian.Uint16(p[:2]))
	p = p[2:]
	if len(p) < extLen {
		return h, fmt.Errorf("relay: truncated extensions")
	}
	p = p[:extLen]
	for len(p) >= 4 {
		typ := binary.BigEndian.Uint16(p[:2])
		n := int(binary.BigEndian.Uint16(p[2:4]))
		p = p[4:]
		if len(p) < n {
			return h, fmt.Errorf("relay: truncated extension %d", typ)
		}
		data := p[:n]
		p = p[n:]
		switch typ {
		case extSNI:
			h.ServerName = parseSNI(data)
		case extALPN:
			h.ALPNs = parseALPN(data)
		}
	}
	return h, nil
}

func parseSNI(data []byte) string {
	if len(data) < 2 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(data[:2]))
	data = data[2:]
	if listLen > len(data) {
		listLen = len(data)
	}
	data = data[:listLen]
	for len(data) >= 3 {
		nameType := data[0]
		n := int(binary.BigEndian.Uint16(data[1:3]))
		data = data[3:]
		if len(data) < n {
			return ""
		}
		if nameType == sniHostName {
			return string(data[:n])
		}
		data = data[n:]
	}
	return ""
}

func parseALPN(data []byte) []string {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[:2]))
	data = data[2:]
	if listLen > len(data) {
		listLen = len(data)
	}
	data = data[:listLen]
	var out []string
	for len(data) >= 1 {
		n := int(data[0])
		data = data[1:]
		if n == 0 || len(data) < n {
			break
		}
		out = append(out, string(data[:n]))
		data = data[n:]
	}
	return out
}
