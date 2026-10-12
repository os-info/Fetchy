package transport

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// relayTokenMagic matches relaytoken.Magic. Duplicated so this package
// does not import relaytoken (relaytoken imports transport).
const relayTokenMagic = "fetchy-relay-token-v1"

// KeyID is a single SNI / directory label for a collector PSK.
type KeyID string

var keyIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// ParseKeyID validates a customer key id. "localhost" is reserved so old
// senders (ServerName=localhost) cannot collide with a tenant.
func ParseKeyID(s string) (KeyID, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("empty key id")
	}
	if strings.EqualFold(s, "localhost") {
		return "", fmt.Errorf("key id %q is reserved", s)
	}
	if !keyIDRe.MatchString(s) {
		return "", fmt.Errorf("invalid key id %q: use letters, digits, dot, hyphen, underscore", s)
	}
	return KeyID(s), nil
}

// KeyIDFromFilename maps "acme.key" → acme. "default.key" is allowed.
// "localhost.key" is rejected.
func KeyIDFromFilename(name string) (KeyID, error) {
	base := filepath.Base(name)
	if !strings.HasSuffix(strings.ToLower(base), ".key") {
		return "", fmt.Errorf("not a .key file: %s", name)
	}
	stem := base[:len(base)-4]
	if strings.EqualFold(stem, "default") {
		return "default", nil
	}
	return ParseKeyID(stem)
}

// KeyStore is id → PSK loaded from a directory of *.key files.
type KeyStore struct {
	keys map[KeyID][]byte
}

// LoadKeyStore reads DIR/*.key (non-recursive). File contents are the PSK
// (one line, CR/LF stripped), minimum 16 bytes.
func LoadKeyStore(dir string) (*KeyStore, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("key-dir: %w", err)
	}
	s := &KeyStore{keys: make(map[KeyID][]byte)}
	seen := make(map[[32]byte]string)
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".key") {
			continue
		}
		id, err := KeyIDFromFilename(e.Name())
		if err != nil {
			return nil, fmt.Errorf("key-dir %s: %w", e.Name(), err)
		}
		path := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("key-dir %s: %w", e.Name(), err)
		}
		if len(data) > 0 && data[len(data)-1] == '\n' {
			data = data[:len(data)-1]
		}
		if len(data) > 0 && data[len(data)-1] == '\r' {
			data = data[:len(data)-1]
		}
		if firstLine, _, _ := strings.Cut(string(data), "\n"); firstLine == relayTokenMagic || strings.HasPrefix(string(data), relayTokenMagic) {
			return nil, fmt.Errorf("key-dir %s: looks like a relay token (%s); use --token-dir", e.Name(), relayTokenMagic)
		}
		if len(data) < 16 {
			return nil, fmt.Errorf("key-dir %s: PSK too short", e.Name())
		}
		fp := sha256.Sum256(data)
		if other, ok := seen[fp]; ok {
			return nil, fmt.Errorf("duplicate PSK in %s and %s", other, e.Name())
		}
		seen[fp] = e.Name()
		info, err := e.Info()
		if err != nil {
			return nil, fmt.Errorf("key-dir %s: %w", e.Name(), err)
		}
		if err := CheckKeyFileMode(path, info.Mode()); err != nil {
			return nil, err
		}
		s.keys[id] = data
	}
	if len(s.keys) == 0 {
		return nil, fmt.Errorf("key-dir %s: no *.key files", dir)
	}
	return s, nil
}

func (s *KeyStore) Get(id KeyID) ([]byte, bool) {
	if s == nil {
		return nil, false
	}
	psk, ok := s.keys[id]
	return psk, ok
}

// Default is the reserved fallback for empty/localhost SNI (default.key).
func (s *KeyStore) Default() (KeyID, []byte, bool) {
	psk, ok := s.Get("default")
	if !ok {
		return "", nil, false
	}
	return "default", psk, true
}

func (s *KeyStore) IDs() []KeyID {
	if s == nil {
		return nil
	}
	out := make([]KeyID, 0, len(s.keys))
	for id := range s.keys {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (s *KeyStore) Len() int {
	if s == nil {
		return 0
	}
	return len(s.keys)
}

// CheckKeyFileMode errors if mode is group/world-readable unless
// FETCHY_INSECURE_KEY_PERMS=1 (warn-only). Unix permission bits are not
// meaningful on Windows, so the check is skipped there.
func CheckKeyFileMode(path string, mode os.FileMode) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if mode.Perm()&0077 == 0 {
		return nil
	}
	if os.Getenv("FETCHY_INSECURE_KEY_PERMS") == "1" {
		fmt.Fprintf(os.Stderr, "fetchy: warning: %s is group/world readable; use mode 0600\n", path)
		return nil
	}
	return fmt.Errorf("%s is group/world readable; use mode 0600 (set FETCHY_INSECURE_KEY_PERMS=1 to override)", path)
}
