// Package relaytoken is the collector↔relay credential, not a customer PSK.
package relaytoken

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/os-info/Fetchy/internal/transport"
)

const (
	Magic           = "fetchy-relay-token-v1"
	ALPNPark        = "fetchy-park"
	ALPNRelayPrefix = "fetchy-relay."
)

// TokenID is a collector slot label. Same charset as a customer key id.
type TokenID = transport.KeyID

// Token is one collector's relay credential.
type Token struct {
	ID     TokenID
	Secret []byte
}

// Store is slot id → raw secret, loaded from a directory of *.token files.
type Store struct {
	tokens map[TokenID][]byte
}

func ParseID(s string) (TokenID, error) {
	return transport.ParseKeyID(s)
}

// IDFromFilename maps "lab-ams.token" → lab-ams.
func IDFromFilename(name string) (TokenID, error) {
	base := filepath.Base(name)
	if !strings.HasSuffix(strings.ToLower(base), ".token") {
		return "", fmt.Errorf("not a .token file: %s", name)
	}
	stem := base[:len(base)-len(".token")]
	return ParseID(stem)
}

// Format writes Magic, a newline, the encoded secret, and a newline.
func Format(secret []byte, hexEnc bool) ([]byte, error) {
	if len(secret) < 16 {
		return nil, fmt.Errorf("token secret must be at least 16 bytes")
	}
	if len(secret) > 1024 {
		return nil, fmt.Errorf("token secret must not exceed 1024 bytes")
	}
	var enc string
	if hexEnc {
		enc = hex.EncodeToString(secret)
	} else {
		enc = base64.StdEncoding.EncodeToString(secret)
	}
	return []byte(Magic + "\n" + enc + "\n"), nil
}

// ParseBytes reads a labeled token file body.
func ParseBytes(id TokenID, data []byte) (Token, error) {
	if id == "" {
		return Token{}, fmt.Errorf("empty token id")
	}
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	lines := bytes.SplitN(data, []byte("\n"), 3)
	if len(lines) < 2 {
		return Token{}, fmt.Errorf("token %s: missing header or secret", id)
	}
	if string(lines[0]) != Magic {
		return Token{}, fmt.Errorf("token %s: missing %s header (not a customer PSK)", id, Magic)
	}
	secretLine := strings.TrimSpace(string(lines[1]))
	if secretLine == "" {
		return Token{}, fmt.Errorf("token %s: empty secret", id)
	}
	secret, err := decodeSecret(secretLine)
	if err != nil {
		return Token{}, fmt.Errorf("token %s: %w", id, err)
	}
	if len(secret) < 16 {
		return Token{}, fmt.Errorf("token %s: secret too short", id)
	}
	if len(secret) > 1024 {
		return Token{}, fmt.Errorf("token %s: secret too long", id)
	}
	return Token{ID: id, Secret: secret}, nil
}

func decodeSecret(s string) ([]byte, error) {
	if isHex(s) && len(s)%2 == 0 {
		out, err := hex.DecodeString(s)
		if err == nil && len(out) >= 16 {
			return out, nil
		}
	}
	out, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("secret is not base64 or hex")
	}
	return out, nil
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.Is(unicode.ASCII_Hex_Digit, r) {
			return false
		}
	}
	return true
}

// ParseFile reads PATH (mode 0600) and takes the slot id from the filename.
func ParseFile(path string) (Token, error) {
	id, err := IDFromFilename(path)
	if err != nil {
		return Token{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Token{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return Token{}, err
	}
	if err := transport.CheckKeyFileMode(path, info.Mode()); err != nil {
		return Token{}, err
	}
	return ParseBytes(id, data)
}

// LoadStore reads DIR/*.token (non-recursive).
func LoadStore(dir string) (*Store, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("token-dir: %w", err)
	}
	s := &Store{tokens: make(map[TokenID][]byte)}
	seen := make(map[[32]byte]string)
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".token") {
			continue
		}
		id, err := IDFromFilename(e.Name())
		if err != nil {
			return nil, fmt.Errorf("token-dir %s: %w", e.Name(), err)
		}
		path := filepath.Join(dir, e.Name())
		tok, err := ParseFile(path)
		if err != nil {
			return nil, fmt.Errorf("token-dir %s: %w", e.Name(), err)
		}
		if tok.ID != id {
			return nil, fmt.Errorf("token-dir %s: id mismatch", e.Name())
		}
		fp := sha256.Sum256(tok.Secret)
		if other, ok := seen[fp]; ok {
			return nil, fmt.Errorf("duplicate token secret in %s and %s", other, e.Name())
		}
		seen[fp] = e.Name()
		s.tokens[id] = tok.Secret
	}
	if len(s.tokens) == 0 {
		return nil, fmt.Errorf("token-dir %s: no *.token files", dir)
	}
	return s, nil
}

// StoreFromToken wraps a single parsed token (relay --token-file).
func StoreFromToken(tok Token) *Store {
	return &Store{tokens: map[TokenID][]byte{tok.ID: append([]byte(nil), tok.Secret...)}}
}

func (s *Store) Get(id TokenID) ([]byte, bool) {
	if s == nil {
		return nil, false
	}
	sec, ok := s.tokens[id]
	return sec, ok
}

func (s *Store) Len() int {
	if s == nil {
		return 0
	}
	return len(s.tokens)
}

func (s *Store) IDs() []TokenID {
	if s == nil {
		return nil
	}
	out := make([]TokenID, 0, len(s.tokens))
	for id := range s.tokens {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func RelayALPN(id TokenID) string {
	return ALPNRelayPrefix + string(id)
}

func IsPark(protos []string) bool {
	for _, p := range protos {
		if p == ALPNPark {
			return true
		}
	}
	return false
}

func SlotFromALPN(protos []string) TokenID {
	for _, p := range protos {
		if strings.HasPrefix(p, ALPNRelayPrefix) {
			id := p[len(ALPNRelayPrefix):]
			parsed, err := ParseID(id)
			if err != nil {
				continue
			}
			return parsed
		}
	}
	return ""
}
