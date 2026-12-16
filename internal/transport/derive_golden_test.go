package transport

import (
	"encoding/hex"
	"testing"
)

// TestDeriveKeyFromPSK_Golden pins the PSK-derived key and its fingerprint to
// the values produced before the Go 1.26 move (raw D/X/Y construction), so the
// derivation stays wire-compatible with older peers.
func TestDeriveKeyFromPSK_Golden(t *testing.T) {
	cases := []struct{ psk, scalar, fingerprint string }{
		{"", "7179aa798442c9a22d7cc20be8f9e1a745ccb95405b2bc1af48fa72bd9cff15c", "cf9c37b2259db05cccb63904140b72b64613a3d62d9e3a920c61ee813f90db70"},
		{"fetchy", "c78d8043f214d7224703675daf2eb672035f31f7f0d5b7d57f8c848c7ca94e51", "31065475634941ffd9e1946d32d4dcf155ebda2826854bf5570a979a4deb192c"},
		{"0123456789abcdef0123456789abcdef", "68dc0b1149791d5c47411c0f6fecbd678ffe6eea5f052ae82a6cf206887f97d5", "b863a2a3331392fd7d6133be9412156bc97f8d15953e9a41909e815fd7d71e3a"},
		{"\x00\xff\x10", "e8fd13840f7ccb4b381b91a7af72e7707a2b539cc2d141a7aabb3d7b5173cfce", "70f9707fe70416303c753f1a960a6bc677b6e87a464aa349334c2c02ecf43a0c"},
	}
	for _, c := range cases {
		k, err := deriveKeyFromPSK([]byte(c.psk))
		if err != nil {
			t.Fatalf("psk %q: %v", c.psk, err)
		}
		raw, err := k.Bytes()
		if err != nil {
			t.Fatalf("psk %q: Bytes: %v", c.psk, err)
		}
		if got := hex.EncodeToString(raw); got != c.scalar {
			t.Errorf("psk %q: scalar %s, want %s", c.psk, got, c.scalar)
		}
		if got := hex.EncodeToString(publicKeyFingerprint(&k.PublicKey)); got != c.fingerprint {
			t.Errorf("psk %q: fingerprint %s, want %s", c.psk, got, c.fingerprint)
		}
	}
}
