package transport

import (
	"crypto/tls"
	"fmt"
	"strings"
	"sync"
)

// ServerTLSFromStore builds a server TLS config that picks a PSK from SNI.
// Empty or "localhost" SNI uses default.key if present.
func ServerTLSFromStore(store *KeyStore) (*tls.Config, error) {
	if store == nil || store.Len() == 0 {
		return nil, fmt.Errorf("empty key store")
	}
	s := &sniServer{store: store, cache: make(map[KeyID]*tls.Config)}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		ClientAuth:             tls.RequireAnyClientCert,
		NextProtos:             []string{ALPNHTTP2, ALPNHTTP11, ALPNFetchy},
		SessionTicketsDisabled: true,
		GetConfigForClient:     s.get,
	}, nil
}

type sniServer struct {
	store *KeyStore
	mu    sync.Mutex
	cache map[KeyID]*tls.Config
}

func (s *sniServer) get(chi *tls.ClientHelloInfo) (*tls.Config, error) {
	id, psk, err := s.lookup(chi.ServerName)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	cfg, ok := s.cache[id]
	s.mu.Unlock()
	if ok {
		return cfg, nil
	}
	cfg, err = NewServerTLSConfig(psk)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.cache[id] = cfg
	s.mu.Unlock()
	return cfg, nil
}

func (s *sniServer) lookup(serverName string) (KeyID, []byte, error) {
	if serverName == "" || strings.EqualFold(serverName, "localhost") {
		id, psk, ok := s.store.Default()
		if !ok {
			return "", nil, fmt.Errorf("no default key")
		}
		return id, psk, nil
	}
	id, err := ParseKeyID(serverName)
	if err != nil {
		return "", nil, err
	}
	psk, ok := s.store.Get(id)
	if !ok {
		return "", nil, fmt.Errorf("unknown key")
	}
	return id, psk, nil
}

// FramerServerName is the TLS SNI from a completed handshake, if the
// framer exposes ConnectionState.
func FramerServerName(f Framer) string {
	type stater interface {
		ConnectionState() tls.ConnectionState
	}
	if s, ok := f.(stater); ok {
		return s.ConnectionState().ServerName
	}
	return ""
}

// AuthenticatedKeyID is the tenant id from a completed TLS handshake SNI.
// Empty/localhost with no mapped default returns "".
func AuthenticatedKeyID(serverName string, store *KeyStore) KeyID {
	if store == nil {
		return ""
	}
	if serverName == "" || strings.EqualFold(serverName, "localhost") {
		id, _, ok := store.Default()
		if !ok {
			return ""
		}
		return id
	}
	id, err := ParseKeyID(serverName)
	if err != nil {
		return ""
	}
	if _, ok := store.Get(id); !ok {
		return ""
	}
	return id
}
