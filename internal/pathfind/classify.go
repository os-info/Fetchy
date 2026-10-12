package pathfind

import (
	"context"
	"errors"
	"net"
	"strings"
)

// ClassifyDial maps a backend dial/handshake error to a probe class.
func ClassifyDial(err error) Class {
	if err == nil {
		return ClassOpen
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ClassFiltered
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return ClassFiltered
	}
	msg := err.Error()
	if strings.Contains(msg, "refused") || strings.Contains(msg, "CONNECTION_REFUSED") {
		return ClassRefused
	}
	if strings.Contains(msg, "TLS") || strings.Contains(msg, "certificate") || strings.Contains(msg, "PSK") || strings.Contains(msg, "handshake") {
		return ClassWrongPeer
	}
	if strings.Contains(msg, "https: status") || strings.Contains(msg, "HTTP") {
		return ClassWrongPeer
	}
	return ClassFiltered
}
