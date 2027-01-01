// Package auth contains the shared-key, certificate pinning, and server
// identity helpers used by both the tunnel server and client.
package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"sync/atomic"
	"time"
)

const (
	// KeyLen is the size in bytes of the shared tunnel key.
	KeyLen = 32
	// PinLen is the size in bytes of the SHA-256 certificate fingerprint.
	PinLen = 32
	// ALPN is the application protocol negotiated by QUIC/TLS.
	ALPN = "goporttunnel/1"
	// ALPNTCP is the application protocol negotiated by the TLS 1.3 over TCP
	// tunnel transport.
	ALPNTCP = "goporttunnel-tcp/1"
)

// Key is a fixed-size shared secret. It deliberately does not implement
// formatting that reveals its contents.
type Key [KeyLen]byte

// ParseKey parses the standard Base64 encoding of a 32-byte shared key.
func ParseKey(s string) (Key, error) {
	var k Key
	if s == "" {
		return k, errors.New("must not be empty")
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != KeyLen {
		return k, errors.New("must be 32 random bytes encoded as standard Base64")
	}
	copy(k[:], raw)
	return k, nil
}

// Encode returns the standard Base64 representation of the key.
func (k Key) Encode() string {
	return base64.StdEncoding.EncodeToString(k[:])
}

// String redacts the key so accidental logging cannot leak it.
func (k Key) String() string {
	return "[redacted]"
}

// GoString redacts the key for %#v formatting as well.
func (k Key) GoString() string {
	return "auth.Key([redacted])"
}

// Equal compares a candidate byte slice against the key in constant time.
// The candidate must have exactly KeyLen bytes; length is checked first.
func (k Key) Equal(candidate []byte) bool {
	if len(candidate) != KeyLen {
		return false
	}
	return subtle.ConstantTimeCompare(k[:], candidate) == 1
}

// Pin is the SHA-256 digest of the server certificate's
// RawSubjectPublicKeyInfo.
type Pin [PinLen]byte

// ParsePin parses a 64-character hexadecimal SHA-256 fingerprint.
func ParsePin(s string) (Pin, error) {
	var p Pin
	if len(s) != PinLen*2 {
		return p, errors.New("must be 64 hexadecimal characters")
	}
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != PinLen {
		return p, errors.New("must be 64 hexadecimal characters")
	}
	copy(p[:], raw)
	return p, nil
}

// String returns the lowercase hexadecimal fingerprint.
func (p Pin) String() string {
	return hex.EncodeToString(p[:])
}

// Equal compares the pin against another pin in constant time.
func (p Pin) Equal(other Pin) bool {
	return subtle.ConstantTimeCompare(p[:], other[:]) == 1
}

// EqualBytes compares the pin against raw digest bytes in constant time.
func (p Pin) EqualBytes(raw []byte) bool {
	if len(raw) != PinLen {
		return false
	}
	return subtle.ConstantTimeCompare(p[:], raw) == 1
}

// Fingerprint computes the certificate pin from a parsed certificate.
func Fingerprint(cert *x509.Certificate) Pin {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	var p Pin
	copy(p[:], sum[:])
	return p
}

// FingerprintPEM computes the pin from a PEM encoded certificate.
func FingerprintPEM(certPEM []byte) (Pin, error) {
	cert, err := parseCertificatePEM(certPEM)
	if err != nil {
		return Pin{}, err
	}
	return Fingerprint(cert), nil
}

func parseCertificatePEM(certPEM []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("invalid certificate PEM")
	}
	if len(rest) != 0 {
		// Allow trailing whitespace but nothing else.
		for _, b := range rest {
			if b != ' ' && b != '\n' && b != '\r' && b != '\t' {
				return nil, errors.New("invalid trailing data in certificate PEM")
			}
		}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return cert, nil
}

// GenerateServerIdentity creates a self-signed server certificate and private
// key. The certificate is valid from now-1h to now+10 years and uses ECDSA
// P-256. The returned pin is derived from the certificate public key.
func GenerateServerIdentity(now time.Time) (certPEM, keyPEM []byte, pin Pin, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, Pin{}, fmt.Errorf("generate server key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, Pin{}, fmt.Errorf("generate certificate serial: %w", err)
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "GoPortTunnel Server", Organization: []string{"GoPortTunnel"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, Pin{}, fmt.Errorf("create server certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, Pin{}, fmt.Errorf("parse generated certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, Pin{}, fmt.Errorf("marshal server private key: %w", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, Fingerprint(cert), nil
}

// ServerTLSConfig builds the TLS configuration for the QUIC server. It checks
// that the certificate and key match and that the certificate is currently
// valid. TLS 1.3 is required by QUIC.
func ServerTLSConfig(certPEM, keyPEM []byte, now time.Time) (*tls.Config, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load server certificate/key: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, errors.New("server certificate contains no certificate")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse server certificate: %w", err)
	}
	if now.Before(leaf.NotBefore) {
		return nil, fmt.Errorf("server certificate is not valid before %s", leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("server certificate expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	pair.Leaf = leaf
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
		NextProtos:   []string{ALPN},
	}, nil
}

// VerifyPinnedCertificate performs the certificate checks required for the
// pinned self-signed server certificate: the peer must present a certificate,
// it must be within its validity period, and its public-key fingerprint must
// equal the configured pin in constant time.
func VerifyPinnedCertificate(rawCerts [][]byte, pin Pin, now time.Time) error {
	if len(rawCerts) == 0 || len(rawCerts[0]) == 0 {
		return errors.New("server presented no certificate")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("parse server certificate: %w", err)
	}
	if now.Before(cert.NotBefore) {
		return fmt.Errorf("server certificate is not valid before %s", cert.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(cert.NotAfter) {
		return fmt.Errorf("server certificate expired at %s", cert.NotAfter.UTC().Format(time.RFC3339))
	}
	got := Fingerprint(cert)
	if !got.Equal(pin) {
		return errors.New("server certificate fingerprint does not match server_pin")
	}
	return nil
}

type verifyFailure struct {
	msg string
}

// ClientTLSConfig builds a TLS configuration for the QUIC transport that
// replaces CA-based verification with strict certificate pinning. Normal
// verification is disabled only because the server certificate is
// self-signed and the client does not possess it; VerifyPeerCertificate is
// mandatory and enforces certificate presence, validity period, and the
// pinned fingerprint during the TLS handshake. The returned function reports
// the verification error recorded by the most recent handshake, if any.
func ClientTLSConfig(pin Pin) (*tls.Config, func() error) {
	return ClientTLSConfigForALPN(pin, ALPN)
}

// ClientTCPTLSConfig is ClientTLSConfig for the TLS 1.3 over TCP transport.
func ClientTCPTLSConfig(pin Pin) (*tls.Config, func() error) {
	return ClientTLSConfigForALPN(pin, ALPNTCP)
}

// ClientTLSConfigForALPN builds a pinned TLS client configuration for the
// given ALPN.
func ClientTLSConfigForALPN(pin Pin, alpn string) (*tls.Config, func() error) {
	var failure atomic.Pointer[verifyFailure]
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{alpn},
		// Replaced by the mandatory VerifyPeerCertificate callback below.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if err := VerifyPinnedCertificate(rawCerts, pin, time.Now()); err != nil {
				failure.Store(&verifyFailure{msg: err.Error()})
				return err
			}
			return nil
		},
	}
	lastFailure := func() error {
		if f := failure.Load(); f != nil {
			return errors.New(f.msg)
		}
		return nil
	}
	return cfg, lastFailure
}
