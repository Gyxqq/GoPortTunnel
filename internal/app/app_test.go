package app

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"goporttunnel/internal/auth"
	"goporttunnel/internal/config"
)

func TestInitServerFiles(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, config.ServerFileName)
	now := time.Now().Truncate(time.Second)
	res, err := InitServerFiles(cfgPath, now)
	if err != nil {
		t.Fatalf("InitServerFiles: %v", err)
	}
	if res.ConfigPath != cfgPath {
		t.Fatalf("ConfigPath = %q, want %q", res.ConfigPath, cfgPath)
	}
	if res.CertPath != filepath.Join(dir, config.ServerCertFile) || res.KeyPath != filepath.Join(dir, config.ServerKeyFile) {
		t.Fatalf("cert/key paths = %q, %q", res.CertPath, res.KeyPath)
	}
	if len(res.Pin.String()) != 64 {
		t.Fatalf("pin = %q, want 64 hex chars", res.Pin)
	}
	if _, err := hex.DecodeString(res.Pin.String()); err != nil {
		t.Fatalf("pin is not hex: %v", err)
	}

	cfg, err := config.LoadServer(res.ConfigPath)
	if err != nil {
		t.Fatalf("generated config does not load: %v", err)
	}
	if len(cfg.Listen) != 1 || cfg.Listen[0] != "0.0.0.0:7000" {
		t.Fatalf("generated listen = %v", cfg.Listen)
	}
	if len(cfg.AllowTCP) != 0 || len(cfg.AllowUDP) != 0 {
		t.Fatalf("generated allow lists must be empty (deny all), got %v %v", cfg.AllowTCP, cfg.AllowUDP)
	}
	keyText := cfg.Key.Encode()
	if keyText == "" {
		t.Fatal("generated key is empty")
	}
	rawKey, err := os.ReadFile(res.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawKey), keyText) {
		t.Fatal("generated config does not contain generated key")
	}
	certPEM, err := os.ReadFile(res.CertPath)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(res.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := auth.FingerprintPEM(certPEM)
	if err != nil || !pin.Equal(res.Pin) {
		t.Fatalf("certificate fingerprint = %s, %v; want %s", pin, err, res.Pin)
	}
	if _, err := auth.ServerTLSConfig(certPEM, keyPEM, time.Now()); err != nil {
		t.Fatalf("generated cert/key do not form a valid TLS identity: %v", err)
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{res.ConfigPath, res.KeyPath} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Fatalf("%s mode = %04o, want 0600", path, perm)
			}
		}
	}

	// Existing files must never be overwritten; a second init refuses and
	// leaves the original files untouched.
	beforeConfig := append([]byte(nil), rawKey...)
	beforeCert := append([]byte(nil), certPEM...)
	beforeKey := append([]byte(nil), keyPEM...)
	_, err = InitServerFiles(cfgPath, now.Add(time.Hour))
	if err == nil || !strings.Contains(err.Error(), "refusing to overwrite") || !strings.Contains(err.Error(), cfgPath) {
		t.Fatalf("second init error = %v, want refusing message with path", err)
	}
	afterConfig, _ := os.ReadFile(res.ConfigPath)
	afterCert, _ := os.ReadFile(res.CertPath)
	afterKey, _ := os.ReadFile(res.KeyPath)
	if !bytes.Equal(beforeConfig, afterConfig) || !bytes.Equal(beforeCert, afterCert) || !bytes.Equal(beforeKey, afterKey) {
		t.Fatal("refused init modified existing files")
	}

	// Another directory gets fresh random key and certificate.
	dir2 := t.TempDir()
	res2, err := InitServerFiles(filepath.Join(dir2, config.ServerFileName), now)
	if err != nil {
		t.Fatalf("second directory init: %v", err)
	}
	cfg2, err := config.LoadServer(res2.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.Key.Encode() == keyText || res2.Pin.Equal(res.Pin) {
		t.Fatal("init reused key or certificate across directories")
	}
}

func TestInitServerFilesRefusesWhenAnyFileExists(t *testing.T) {
	names := []string{config.ServerFileName, config.ServerCertFile, config.ServerKeyFile}
	for _, existing := range names {
		t.Run(existing, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, existing)
			original := []byte("keep me")
			if err := os.WriteFile(path, original, 0o600); err != nil {
				t.Fatal(err)
			}
			cfgPath := filepath.Join(dir, config.ServerFileName)
			_, err := InitServerFiles(cfgPath, time.Now())
			if err == nil || !strings.Contains(err.Error(), "refusing to overwrite") || !strings.Contains(err.Error(), path) {
				t.Fatalf("InitServerFiles error = %v, want refusal naming %s", err, path)
			}
			data, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(data, original) {
				t.Fatalf("existing file %s was modified (data=%q, err=%v)", path, data, err)
			}
			for _, other := range names {
				if other == existing {
					continue
				}
				otherPath := filepath.Join(dir, other)
				if _, err := os.Stat(otherPath); !os.IsNotExist(err) {
					t.Fatalf("file %s was created despite refusal (err=%v)", otherPath, err)
				}
			}
		})
	}
}

func TestInitServerFilesMissingDirectory(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "no-such-dir")
	cfgPath := filepath.Join(missingDir, config.ServerFileName)
	if _, err := InitServerFiles(cfgPath, time.Now()); err == nil || !strings.Contains(err.Error(), missingDir) {
		t.Fatalf("missing directory error = %v, want directory path", err)
	}
}

func TestParseCLI(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	defaultServer := filepath.Join(filepath.Dir(exe), config.ServerFileName)
	defaultClient := filepath.Join(filepath.Dir(exe), config.ClientFileName)

	tmp := t.TempDir()
	t.Chdir(tmp)
	absRel, err := filepath.Abs("rel/server.toml")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		args       []string
		defaultFn  string
		allowInit  bool
		wantPath   string
		wantInit   bool
		wantHelp   bool
		wantErrSub string
	}{
		{"default server", nil, config.ServerFileName, true, defaultServer, false, false, ""},
		{"default client", nil, config.ClientFileName, false, defaultClient, false, false, ""},
		{"server init", []string{"init"}, config.ServerFileName, true, defaultServer, true, false, ""},
		{"init with relative -c", []string{"init", "-c", "rel/server.toml"}, config.ServerFileName, true, absRel, true, false, ""},
		{"init after -c", []string{"-c=rel/server.toml", "init"}, config.ServerFileName, true, absRel, true, false, ""},
		{"-c value", []string{"-c", "rel/server.toml"}, config.ServerFileName, true, absRel, false, false, ""},
		{"help", []string{"--help"}, config.ServerFileName, true, "", false, true, ""},
		{"short help", []string{"-h"}, config.ServerFileName, true, "", false, true, ""},
		{"unknown arg", []string{"bogus"}, config.ServerFileName, true, "", false, false, "unexpected argument"},
		{"client init rejected", []string{"init"}, config.ClientFileName, false, "", false, false, "unexpected argument"},
		{"duplicate init", []string{"init", "init"}, config.ServerFileName, true, "", false, false, "duplicate"},
		{"missing -c value", []string{"-c"}, config.ServerFileName, true, "", false, false, "-c requires"},
		{"empty -c value", []string{"-c", ""}, config.ServerFileName, true, "", false, false, "non-empty"},
		{"empty -c= value", []string{"-c="}, config.ServerFileName, true, "", false, false, "non-empty"},
		{"duplicate -c", []string{"-c", "a", "-c", "b"}, config.ServerFileName, true, "", false, false, "duplicate -c"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, initMode, help, err := parseCLI(tc.args, tc.defaultFn, tc.allowInit)
			if tc.wantErrSub != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("err = %v, want substring %q", err, tc.wantErrSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseCLI: %v", err)
			}
			if path != tc.wantPath || initMode != tc.wantInit || help != tc.wantHelp {
				t.Fatalf("got path=%q init=%v help=%v; want %q %v %v", path, initMode, help, tc.wantPath, tc.wantInit, tc.wantHelp)
			}
		})
	}
}

func TestMainServerInitOutputAndErrors(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, config.ServerFileName)
	var out, errOut bytes.Buffer
	code := MainServer([]string{"init", "-c", cfgPath}, &out, &errOut)
	if code != 0 {
		t.Fatalf("init exit code = %d, stderr = %q", code, errOut.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("init wrote stderr: %q", errOut.String())
	}
	pinRe := regexp.MustCompile(`server_pin = "([0-9a-f]{64})"`)
	m := pinRe.FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("init output missing 64-hex server_pin: %q", out.String())
	}
	if !strings.Contains(out.String(), cfgPath) {
		t.Fatalf("init output missing config path %s: %q", cfgPath, out.String())
	}
	cfg, err := config.LoadServer(cfgPath)
	if err != nil {
		t.Fatalf("generated config: %v", err)
	}
	if strings.Contains(out.String(), cfg.Key.Encode()) {
		t.Fatal("init output leaked the generated key")
	}
	pin, err := auth.ParsePin(m[1])
	if err != nil {
		t.Fatalf("printed pin invalid: %v", err)
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, config.ServerCertFile))
	if err != nil {
		t.Fatal(err)
	}
	filePin, err := auth.FingerprintPEM(certPEM)
	if err != nil || !filePin.Equal(pin) {
		t.Fatalf("printed pin = %s, certificate pin = %s (%v)", pin, filePin, err)
	}

	// Duplicate init fails with clear nonzero error and does not overwrite.
	out.Reset()
	errOut.Reset()
	code = MainServer([]string{"init", "-c", cfgPath}, &out, &errOut)
	if code == 0 {
		t.Fatal("duplicate init exited 0")
	}
	if !strings.Contains(errOut.String(), "refusing to overwrite") || !strings.Contains(errOut.String(), cfgPath) {
		t.Fatalf("duplicate init stderr = %q", errOut.String())
	}

	// Missing server config via -c.
	missing := filepath.Join(t.TempDir(), "missing.toml")
	out.Reset()
	errOut.Reset()
	code = MainServer([]string{"-c", missing}, &out, &errOut)
	if code == 0 || !strings.Contains(errOut.String(), missing) {
		t.Fatalf("missing server config: code=%d stderr=%q", code, errOut.String())
	}

	// Invalid config names file path and field.
	badPath := filepath.Join(t.TempDir(), "bad.toml")
	if err := os.WriteFile(badPath, []byte("listen = \"127.0.0.1:7000\"\nkey = \"x\"\nallow_tcp = []\nallow_udp = []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	code = MainServer([]string{"-c", badPath}, &out, &errOut)
	if code == 0 || !strings.Contains(errOut.String(), badPath) || !strings.Contains(errOut.String(), "key") {
		t.Fatalf("invalid server config: code=%d stderr=%q", code, errOut.String())
	}

	out.Reset()
	errOut.Reset()
	code = MainServer([]string{"--help"}, &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "usage: tunnel-server") {
		t.Fatalf("help: code=%d stdout=%q", code, out.String())
	}
	out.Reset()
	errOut.Reset()
	code = MainServer([]string{"--bogus"}, &out, &errOut)
	if code == 0 || !strings.Contains(errOut.String(), "usage: tunnel-server") {
		t.Fatalf("usage error: code=%d stderr=%q", code, errOut.String())
	}
}

func TestMainClientErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing-client.toml")
	var out, errOut bytes.Buffer
	code := MainClient([]string{"-c", missing}, &out, &errOut)
	if code == 0 || !strings.Contains(errOut.String(), missing) {
		t.Fatalf("missing client config: code=%d stderr=%q", code, errOut.String())
	}

	// Unknown field error must name path and field.
	badPath := filepath.Join(t.TempDir(), "client.toml")
	content := "server = \"127.0.0.1:7000\"\nkey = \"x\"\nserver_pin = \"y\"\ntcp = []\nudp = []\nextra = 1\n"
	if err := os.WriteFile(badPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	code = MainClient([]string{"-c", badPath}, &out, &errOut)
	if code == 0 || !strings.Contains(errOut.String(), badPath) || !strings.Contains(errOut.String(), "extra") {
		t.Fatalf("invalid client config: code=%d stderr=%q", code, errOut.String())
	}

	out.Reset()
	errOut.Reset()
	code = MainClient([]string{"init"}, &out, &errOut)
	if code == 0 || !strings.Contains(errOut.String(), "unexpected argument") {
		t.Fatalf("client init: code=%d stderr=%q", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	code = MainClient([]string{"--help"}, &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "usage: tunnel-client") {
		t.Fatalf("client help: code=%d stdout=%q", code, out.String())
	}
}
