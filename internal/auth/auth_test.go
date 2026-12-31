package auth

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestParseKey(t *testing.T) {
	var raw [KeyLen]byte
	for i := range raw {
		raw[i] = byte(i*7 + 3)
	}
	encoded := base64.StdEncoding.EncodeToString(raw[:])
	k, err := ParseKey(encoded)
	if err != nil {
		t.Fatalf("ParseKey valid: %v", err)
	}
	if !k.Equal(raw[:]) {
		t.Fatal("parsed key does not equal raw bytes")
	}
	if k.Encode() != encoded {
		t.Fatalf("Encode = %q, want %q", k.Encode(), encoded)
	}
	if k.Equal(raw[:31]) {
		t.Fatal("short candidate must not equal key")
	}
	other := raw
	other[0] ^= 1
	if k.Equal(other[:]) {
		t.Fatal("modified candidate must not equal key")
	}

	bad := []string{
		"",
		"<双方填写相同的随机密钥>",
		"not-base64!!!",
		base64.StdEncoding.EncodeToString(raw[:31]),
		base64.StdEncoding.EncodeToString(append(raw[:], 1)),
		base64.RawStdEncoding.EncodeToString(raw[:]),
	}
	for _, s := range bad {
		if _, err := ParseKey(s); err == nil {
			t.Errorf("ParseKey(%q) succeeded, want error", s)
		}
	}

	// Formatting the key must never reveal its contents.
	formatted := fmt.Sprintf("%v %s %#v %+v", k, k, k, k)
	if strings.Contains(formatted, encoded) || strings.Contains(formatted, "AQID") {
		t.Fatalf("key formatting leaked key material: %q", formatted)
	}
}

func TestParsePin(t *testing.T) {
	var raw [PinLen]byte
	for i := range raw {
		raw[i] = byte(255 - i)
	}
	lower := hex.EncodeToString(raw[:])
	upper := strings.ToUpper(lower)
	p, err := ParsePin(lower)
	if err != nil {
		t.Fatalf("ParsePin lower: %v", err)
	}
	if p.String() != lower {
		t.Fatalf("String = %q, want %q", p.String(), lower)
	}
	pu, err := ParsePin(upper)
	if err != nil {
		t.Fatalf("ParsePin upper: %v", err)
	}
	if !p.Equal(pu) || !p.EqualBytes(raw[:]) {
		t.Fatal("pins should match regardless of hex case")
	}
	var modified [PinLen]byte
	copy(modified[:], raw[:])
	modified[5] ^= 0x80
	if p.EqualBytes(modified[:]) || p.EqualBytes(raw[:31]) {
		t.Fatal("modified/short pins must not match")
	}
	for _, s := range []string{"", "<服务端初始化时输出的公钥指纹>", lower[:63], lower + "0", strings.Repeat("z", 64)} {
		if _, err := ParsePin(s); err == nil {
			t.Errorf("ParsePin(%q) succeeded, want error", s)
		}
	}
}

func TestGenerateServerIdentityAndVerify(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	certPEM, keyPEM, pin, err := GenerateServerIdentity(now)
	if err != nil {
		t.Fatalf("GenerateServerIdentity: %v", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("certificate PEM missing: %q", string(certPEM))
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	wantSum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	if !pin.EqualBytes(wantSum[:]) {
		t.Fatalf("pin = %s, want %x", pin, wantSum)
	}
	pemPin, err := FingerprintPEM(certPEM)
	if err != nil || !pemPin.Equal(pin) {
		t.Fatalf("FingerprintPEM = %s, %v; want %s", pemPin, err, pin)
	}
	if len(pin.String()) != 64 {
		t.Fatalf("pin hex length = %d, want 64", len(pin.String()))
	}

	tlsCfg, err := ServerTLSConfig(certPEM, keyPEM, now)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	if len(tlsCfg.Certificates) != 1 || tlsCfg.MinVersion < 0x0304 {
		t.Fatal("server TLS config must carry the certificate and require TLS 1.3")
	}
	if _, err := ServerTLSConfig(certPEM, keyPEM, now.AddDate(11, 0, 0)); err == nil {
		t.Fatal("ServerTLSConfig accepted an expired certificate")
	}
	if _, err := ServerTLSConfig(certPEM, []byte("not a key"), now); err == nil {
		t.Fatal("ServerTLSConfig accepted an invalid private key")
	}
	if _, err := ServerTLSConfig([]byte("not a cert"), keyPEM, now); err == nil {
		t.Fatal("ServerTLSConfig accepted an invalid certificate")
	}

	rawCerts := [][]byte{cert.Raw}
	if err := VerifyPinnedCertificate(rawCerts, pin, now); err != nil {
		t.Fatalf("VerifyPinnedCertificate correct pin: %v", err)
	}
	wrong := pin
	wrong[0] ^= 0xff
	if err := VerifyPinnedCertificate(rawCerts, wrong, now); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("wrong pin error = %v", err)
	}
	if err := VerifyPinnedCertificate(nil, pin, now); err == nil || !strings.Contains(err.Error(), "no certificate") {
		t.Fatalf("missing cert error = %v", err)
	}
	if err := VerifyPinnedCertificate([][]byte{{0x01, 0x02}}, pin, now); err == nil {
		t.Fatal("invalid certificate DER accepted")
	}
	if err := VerifyPinnedCertificate(rawCerts, pin, cert.NotBefore.Add(-time.Second)); err == nil || !strings.Contains(err.Error(), "not valid before") {
		t.Fatalf("not-before check error = %v", err)
	}
	if err := VerifyPinnedCertificate(rawCerts, pin, cert.NotAfter.Add(time.Second)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expiry check error = %v", err)
	}
}

func TestClientTLSConfigPinsDuringHandshakeCallback(t *testing.T) {
	now := time.Now()
	certPEM, _, pin, err := GenerateServerIdentity(now)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	cfg, failure := ClientTLSConfig(pin)
	if cfg.InsecureSkipVerify != true {
		// InsecureSkipVerify is only acceptable because the mandatory
		// callback below replaces normal verification.
		t.Fatal("custom pin verification setup changed; review TLS verification")
	}
	if cfg.VerifyPeerCertificate == nil {
		t.Fatal("VerifyPeerCertificate callback is nil")
	}
	if cfg.MinVersion < 0x0304 || len(cfg.NextProtos) == 0 {
		t.Fatal("client TLS config must require TLS 1.3 and set ALPN")
	}
	if err := cfg.VerifyPeerCertificate([][]byte{cert.Raw}, nil); err != nil {
		t.Fatalf("callback rejected correct certificate: %v", err)
	}
	if err := failure(); err != nil {
		t.Fatalf("failure report after success: %v", err)
	}

	wrongPin := pin
	wrongPin[0] ^= 0xff
	badCfg, badFailure := ClientTLSConfig(wrongPin)
	if err := badCfg.VerifyPeerCertificate([][]byte{cert.Raw}, nil); err == nil {
		t.Fatal("callback accepted wrong pin")
	}
	if err := badFailure(); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("failure report after wrong pin = %v", err)
	}
	emptyCfg, emptyFailure := ClientTLSConfig(pin)
	if err := emptyCfg.VerifyPeerCertificate(nil, nil); err == nil {
		t.Fatal("callback accepted missing certificate")
	}
	if err := emptyFailure(); err == nil {
		t.Fatal("failure report after missing cert is nil")
	}
}
