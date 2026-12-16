// Package transport provides TLS 1.3 transport layer with PSK-based authentication.
//
// PSK Implementation Approach:
// Go's standard TLS library has limited native PSK support for TLS 1.3.
// This implementation uses PSK-derived certificates where:
//  1. A deterministic key pair is derived from the PSK using HKDF
//  2. A self-signed certificate is generated from that key
//  3. Verification is done by checking that the peer's certificate public key
//     matches what we expect from the shared PSK
//
// This provides mutual authentication: both parties must possess the same PSK
// to successfully complete the TLS handshake.
//
// Security considerations:
// - The PSK should be at least 32 bytes of cryptographically random data
// - TLS 1.3 provides forward secrecy via ephemeral key exchange
// - The derived key is deterministic, so PSK confidentiality is critical
package transport

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"time"

	"golang.org/x/crypto/hkdf"
)

// ALPN protocol IDs for the TCP/443 split: HTTPS control vs dedicated data.
const (
	ALPNHTTP2  = "h2"
	ALPNHTTP11 = "http/1.1"
	ALPNFetchy = "fetchy"
)

// deriveKeyFromPSK derives a deterministic ECDSA private key from a PSK using HKDF.
// This ensures both client and server derive exactly the same key pair.
//
// SECURITY NOTE (H3): The HKDF derivation is deterministic for a given PSK.
// This is intentional — both sides must independently derive the same
// certificate to authenticate each other. TLS 1.3 provides forward
// secrecy for session keys via ephemeral ECDHE key exchange.
// Per-session randomness is achieved through the TLS handshake itself.
func deriveKeyFromPSK(psk []byte) (*ecdsa.PrivateKey, error) {
	curve := elliptic.P256()

	// Use HKDF to derive key material from PSK
	info := []byte("fetchy-tls-psk-key-v1")
	// SECURITY: Use an application-specific salt instead of nil (M3 — MEDIUM).
	salt := []byte("fetchy-hkdf-salt-v1")
	hkdfReader := hkdf.New(sha256.New, psk, salt, info)

	// Read enough bytes for the private key (P256 needs 32 bytes)
	// We read extra to ensure we get a valid scalar
	keyBytes := make([]byte, 64)
	if _, err := io.ReadFull(hkdfReader, keyBytes); err != nil {
		return nil, fmt.Errorf("failed to derive key material: %w", err)
	}

	// Convert to a valid scalar for P256
	// The scalar must be in range [1, n-1] where n is the curve order
	n := curve.Params().N
	k := new(big.Int).SetBytes(keyBytes)
	k.Mod(k, new(big.Int).Sub(n, big.NewInt(1))) // k = k mod (n-1)
	k.Add(k, big.NewInt(1))                      // k = k + 1, ensuring k >= 1

	// Create the private key from the fixed-width big-endian scalar. Same key
	// as setting D/X/Y by hand (pinned by TestDeriveKeyFromPSK_Golden), without
	// the raw big.Int fields deprecated in Go 1.26.
	priv, err := ecdsa.ParseRawPrivateKey(curve, k.FillBytes(make([]byte, 32)))
	if err != nil {
		return nil, fmt.Errorf("failed to build derived key: %w", err)
	}
	return priv, nil
}

// generateCertFromPSK creates a self-signed certificate using the PSK-derived key.
func generateCertFromPSK(psk []byte) (tls.Certificate, *ecdsa.PublicKey, error) {
	privateKey, err := deriveKeyFromPSK(psk)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("failed to derive key from PSK: %w", err)
	}

	// SECURITY: Use a random serial number to prevent fingerprinting (M4 — MEDIUM).
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("failed to generate serial number: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		// SECURITY: Non-identifying subject to avoid fingerprinting (M4).
		Subject: pkix.Name{
			CommonName: fmt.Sprintf("node-%s", hex.EncodeToString(serialNumber.Bytes()[:8])),
		},
		NotBefore: time.Now().Add(-1 * time.Hour),
		// SECURITY: 24-hour validity — certificates are ephemeral per transfer (L5 — LOW).
		NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
		},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "fetchy"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}

	// Self-sign the certificate (uses crypto/rand internally for signature nonce)
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	// Encode to PEM
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	keyDER, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("failed to marshal private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	// Parse back into tls.Certificate
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	return cert, &privateKey.PublicKey, nil
}

// getExpectedPublicKey derives the expected public key from a PSK.
func getExpectedPublicKey(psk []byte) (*ecdsa.PublicKey, error) {
	privateKey, err := deriveKeyFromPSK(psk)
	if err != nil {
		return nil, err
	}
	return &privateKey.PublicKey, nil
}

// publicKeyFingerprint returns a fingerprint of an ECDSA public key.
func publicKeyFingerprint(pub *ecdsa.PublicKey) []byte {
	// SHA-256 over the fixed-width X||Y coordinates (32 bytes each for P-256):
	// the uncompressed point encoding without its 0x04 prefix. A key that
	// cannot be encoded yields nil, which never matches a valid fingerprint.
	raw, err := pub.Bytes()
	if err != nil || len(raw) < 1 || raw[0] != 4 {
		return nil
	}
	sum := sha256.Sum256(raw[1:])
	return sum[:]
}

// verifyPeerCertificate creates a verification function that checks if the peer's
// certificate contains the expected PSK-derived public key.
func verifyPeerCertificate(expectedPubKey *ecdsa.PublicKey) func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	expectedFingerprint := publicKeyFingerprint(expectedPubKey)

	return func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("no peer certificate provided")
		}

		// Parse the peer's certificate
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("failed to parse peer certificate: %w", err)
		}

		// Extract the public key
		peerPubKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("peer certificate does not contain an ECDSA public key")
		}

		// Compare fingerprints
		peerFingerprint := publicKeyFingerprint(peerPubKey)
		if !bytes.Equal(peerFingerprint, expectedFingerprint) {
			return fmt.Errorf("peer certificate public key does not match expected PSK-derived key")
		}

		return nil
	}
}

// NewTLSConfig creates a TLS 1.3 configuration using PSK-derived certificates.
// The PSK is used to derive a deterministic key pair. Verification is done by
// checking that the peer's certificate contains the expected public key.
func NewTLSConfig(psk []byte) (*tls.Config, error) {
	// SECURITY: Don't reveal key length expectations in error messages (L4 — LOW).
	if len(psk) < 16 {
		return nil, fmt.Errorf("PSK too short")
	}

	cert, expectedPubKey, err := generateCertFromPSK(psk)
	if err != nil {
		return nil, fmt.Errorf("failed to generate certificate from PSK: %w", err)
	}

	verify := verifyPeerCertificate(expectedPubKey)
	// nosemgrep: problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification.bypass-tls-verification -- chain checks are replaced by VerifyPeerCertificate, which pins the leaf to the PSK-derived key
	config := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		// Skip standard verification, use our custom PSK-based verification
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: verify,
		// H-6/M-1: tickets would skip VerifyPeerCertificate; re-pin the leaf
		// on every handshake (including resume) to the expected PSK public key.
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("no peer certificate provided")
			}
			return verify([][]byte{cs.PeerCertificates[0].Raw}, nil)
		},
		ClientAuth: tls.RequireAnyClientCert,
	}

	return config, nil
}

// NewServerTLSConfig creates a TLS configuration for server use.
func NewServerTLSConfig(psk []byte) (*tls.Config, error) {
	config, err := NewTLSConfig(psk)
	if err != nil {
		return nil, err
	}

	// Server requires client certificate
	config.ClientAuth = tls.RequireAnyClientCert
	// ALPN split: HTTPS control (h2 / http/1.1) vs dedicated Fetchy-TLS data.
	config.NextProtos = []string{ALPNHTTP2, ALPNHTTP11, ALPNFetchy}

	return config, nil
}

// NewClientTLSConfig creates a TLS configuration for client use.
// serverName is sent as SNI (key id). Empty becomes "localhost" so 1.2.x
// collectors (single PSK, SNI ignored) keep working.
func NewClientTLSConfig(psk []byte, serverName string) (*tls.Config, error) {
	config, err := NewTLSConfig(psk)
	if err != nil {
		return nil, err
	}

	if serverName == "" {
		serverName = "localhost"
	}
	config.ServerName = serverName

	return config, nil
}

// GeneratePSK generates a cryptographically secure PSK of the specified length.
func GeneratePSK(length int) ([]byte, error) {
	if length < 16 {
		return nil, fmt.Errorf("PSK length must be at least 16 bytes")
	}
	psk := make([]byte, length)
	if _, err := io.ReadFull(rand.Reader, psk); err != nil {
		return nil, fmt.Errorf("failed to generate PSK: %w", err)
	}
	return psk, nil
}

// PSKFingerprint returns a fingerprint of the expected public key for a PSK.
// This can be used for debugging or verification purposes.
func PSKFingerprint(psk []byte) ([]byte, error) {
	pubKey, err := getExpectedPublicKey(psk)
	if err != nil {
		return nil, err
	}
	return publicKeyFingerprint(pubKey), nil
}
