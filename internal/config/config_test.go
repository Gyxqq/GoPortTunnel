package config

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goporttunnel/internal/auth"
)

func b64Key(t *testing.T) string {
	t.Helper()
	raw := make([]byte, auth.KeyLen)
	for i := range raw {
		raw[i] = byte(i*11 + 5)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func validPin(t *testing.T) string {
	t.Helper()
	p, err := auth.ParsePin(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	return p.String()
}

func writeConfigFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func serverTOML(key string, allowTCP, allowUDP string) string {
	return "listen = \"127.0.0.1:7000\"\nkey = \"" + key + "\"\nallow_tcp = " + allowTCP + "\nallow_udp = " + allowUDP + "\n"
}

func clientTOML(server, key, pin, bind, tcp, udp string) string {
	s := "server = \"" + server + "\"\nkey = \"" + key + "\"\nserver_pin = \"" + pin + "\"\n"
	if bind != "" {
		s += "bind = \"" + bind + "\"\n"
	}
	s += "tcp = " + tcp + "\nudp = " + udp + "\n"
	return s
}

func TestLoadServerValid(t *testing.T) {
	key := b64Key(t)
	path := writeConfigFile(t, "server.toml", serverTOML(key, "[22, 8080, 3306, 25565]", "[9000]"))
	cfg, err := LoadServer(path)
	if err != nil {
		t.Fatalf("LoadServer: %v", err)
	}
	if len(cfg.Listen) != 1 || cfg.Listen[0] != "127.0.0.1:7000" {
		t.Fatalf("Listen = %v", cfg.Listen)
	}
	if cfg.Key.Encode() != key {
		t.Fatal("key mismatch")
	}
	wantTCP := []uint16{22, 8080, 3306, 25565}
	if len(cfg.AllowTCP) != len(wantTCP) {
		t.Fatalf("AllowTCP length = %d", len(cfg.AllowTCP))
	}
	for i := range wantTCP {
		if cfg.AllowTCP[i] != wantTCP[i] {
			t.Fatalf("AllowTCP[%d] = %d, want %d", i, cfg.AllowTCP[i], wantTCP[i])
		}
	}
	if len(cfg.AllowUDP) != 1 || cfg.AllowUDP[0] != 9000 {
		t.Fatalf("AllowUDP = %v", cfg.AllowUDP)
	}

	// Empty lists explicitly deny all ports; same numeric port across protocols is allowed.
	path = writeConfigFile(t, "empty.toml", serverTOML(key, "[]", "[]"))
	cfg, err = LoadServer(path)
	if err != nil {
		t.Fatalf("LoadServer empty lists: %v", err)
	}
	if len(cfg.AllowTCP) != 0 || len(cfg.AllowUDP) != 0 {
		t.Fatal("empty allow lists should stay empty")
	}
	path = writeConfigFile(t, "same.toml", serverTOML(key, "[9000]", "[9000]"))
	if _, err := LoadServer(path); err != nil {
		t.Fatalf("same port across protocols should be allowed: %v", err)
	}
	// IPv6 listen address.
	ipv6 := "listen = \"[::1]:7000\"\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n"
	path = writeConfigFile(t, "ipv6.toml", ipv6)
	if _, err := LoadServer(path); err != nil {
		t.Fatalf("IPv6 listen: %v", err)
	}
}

func TestLoadServerErrors(t *testing.T) {
	key := b64Key(t)
	cases := []struct {
		name  string
		toml  string
		field string
	}{
		{"empty file", "", "listen"},
		{"unknown field", "listen = \"127.0.0.1:7000\"\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\nfoo = 1\n", "foo"},
		{"unknown table", "listen = \"127.0.0.1:7000\"\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n[extra]\nx = 1\n", "extra"},
		{"missing key", "listen = \"127.0.0.1:7000\"\nallow_tcp = []\nallow_udp = []\n", "key"},
		{"missing tcp", "listen = \"127.0.0.1:7000\"\nkey = \"" + key + "\"\nallow_udp = []\n", "allow_tcp"},
		{"missing udp", "listen = \"127.0.0.1:7000\"\nkey = \"" + key + "\"\nallow_tcp = []\n", "allow_udp"},
		{"empty key", serverTOML("", "[]", "[]"), "key"},
		{"placeholder key", serverTOML("<双方填写相同的随机密钥>", "[]", "[]"), "key"},
		{"key wrong length", serverTOML(base64.StdEncoding.EncodeToString(make([]byte, 31)), "[]", "[]"), "key"},
		{"hostname listen", "listen = \"localhost:7000\"\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n", "listen"},
		{"listen port zero", "listen = \"127.0.0.1:0\"\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n", "listen"},
		{"listen port too big", "listen = \"127.0.0.1:65536\"\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n", "listen"},
		{"listen no port", "listen = \"127.0.0.1\"\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n", "listen"},
		{"listen whitespace", "listen = \" 127.0.0.1:7000\"\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n", "listen"},
		{"listen wrong type", "listen = 7000\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n", "listen"},
		{"tcp wrong type", serverTOML(key, "\"22\"", "[]"), "allow_tcp"},
		{"tcp port zero", serverTOML(key, "[0]", "[]"), "allow_tcp"},
		{"tcp port too big", serverTOML(key, "[65536]", "[]"), "allow_tcp"},
		{"tcp duplicate", serverTOML(key, "[22, 22]", "[]"), "allow_tcp"},
		{"udp negative", serverTOML(key, "[]", "[-1]"), "allow_udp"},
		{"udp float", serverTOML(key, "[]", "[1.5]"), "allow_udp"},
		{"key wrong type", "listen = \"127.0.0.1:7000\"\nkey = 123\nallow_tcp = []\nallow_udp = []\n", "key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfigFile(t, "server.toml", tc.toml)
			_, err := LoadServer(path)
			if err == nil {
				t.Fatal("LoadServer succeeded, want error")
			}
			var cfgErr *Error
			if !errors.As(err, &cfgErr) {
				t.Fatalf("error type = %T (%v), want *config.Error", err, err)
			}
			if cfgErr.Path != path {
				t.Fatalf("error path = %q, want %q", cfgErr.Path, path)
			}
			if cfgErr.Field != tc.field {
				t.Fatalf("error field = %q, want %q (error: %v)", cfgErr.Field, tc.field, err)
			}
			if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("error message %q must contain path and field", err.Error())
			}
		})
	}

	missingPath := filepath.Join(t.TempDir(), "does-not-exist.toml")
	if _, err := LoadServer(missingPath); err == nil || !strings.Contains(err.Error(), missingPath) {
		t.Fatalf("missing file error = %v, want path", err)
	}
	syntaxPath := writeConfigFile(t, "bad.toml", "listen = [unterminated\n")
	if _, err := LoadServer(syntaxPath); err == nil || !strings.Contains(err.Error(), syntaxPath) {
		t.Fatalf("syntax error = %v, want path", err)
	}
}

func TestLoadClientValid(t *testing.T) {
	key := b64Key(t)
	pin := validPin(t)
	content := clientTOML("203.0.113.10:7000", key, pin, "0.0.0.0",
		`["2222:22", "8080:8080", "3306:3306", "25565:25565"]`, `["9000:9000"]`)
	path := writeConfigFile(t, "client.toml", content)
	cfg, err := LoadClient(path)
	if err != nil {
		t.Fatalf("LoadClient: %v", err)
	}
	if cfg.Server != "203.0.113.10:7000" || len(cfg.Bind) != 1 || cfg.Bind[0] != "0.0.0.0" {
		t.Fatalf("server/bind = %q/%v", cfg.Server, cfg.Bind)
	}
	if cfg.Key.Encode() != key {
		t.Fatal("key mismatch")
	}
	if cfg.ServerPin.String() != pin {
		t.Fatalf("pin = %s, want %s", cfg.ServerPin, pin)
	}
	if len(cfg.TCP) != 4 || cfg.TCP[0] != (Mapping{2222, 22}) || cfg.TCP[3] != (Mapping{25565, 25565}) {
		t.Fatalf("TCP mappings = %+v", cfg.TCP)
	}
	if len(cfg.UDP) != 1 || cfg.UDP[0] != (Mapping{9000, 9000}) {
		t.Fatalf("UDP mappings = %+v", cfg.UDP)
	}

	// Bind defaults to loopback when omitted.
	path = writeConfigFile(t, "default-bind.toml", clientTOML("localhost:7000", key, pin, "", `[]`, `[]`))
	cfg, err = LoadClient(path)
	if err != nil {
		t.Fatalf("LoadClient default bind: %v", err)
	}
	if len(cfg.Bind) != 1 || cfg.Bind[0] != "127.0.0.1" {
		t.Fatalf("default bind = %v, want [127.0.0.1]", cfg.Bind)
	}
	if len(cfg.TCP) != 0 || len(cfg.UDP) != 0 {
		t.Fatal("empty mapping lists should stay empty")
	}

	// Same local port in TCP and UDP is allowed; uppercase pin and IPv6 server are valid.
	upperPin := strings.ToUpper(pin)
	path = writeConfigFile(t, "same-port.toml", clientTOML("[::1]:7000", key, upperPin, "::1", `["9000:1"]`, `["9000:2"]`))
	cfg, err = LoadClient(path)
	if err != nil {
		t.Fatalf("LoadClient same local port across protocols: %v", err)
	}
	if len(cfg.TCP) != 1 || len(cfg.UDP) != 1 || len(cfg.Bind) != 1 || cfg.Bind[0] != "::1" {
		t.Fatalf("cfg = %+v", cfg)
	}

	// Hostnames are accepted for the server endpoint.
	path = writeConfigFile(t, "hostname.toml", clientTOML("tunnel.example.com:7000", key, pin, "", `[]`, `[]`))
	if _, err := LoadClient(path); err != nil {
		t.Fatalf("LoadClient hostname: %v", err)
	}
}

func TestLoadClientErrors(t *testing.T) {
	key := b64Key(t)
	pin := validPin(t)
	good := func() string {
		return clientTOML("203.0.113.10:7000", key, pin, "127.0.0.1", `["2222:22"]`, `["9000:9000"]`)
	}
	cases := []struct {
		name  string
		toml  string
		field string
	}{
		{"unknown field", good() + "extra = true\n", "extra"},
		{"missing server", "key = \"" + key + "\"\nserver_pin = \"" + pin + "\"\ntcp = []\nudp = []\n", "server"},
		{"missing key", "server = \"203.0.113.10:7000\"\nserver_pin = \"" + pin + "\"\ntcp = []\nudp = []\n", "key"},
		{"missing pin", "server = \"203.0.113.10:7000\"\nkey = \"" + key + "\"\ntcp = []\nudp = []\n", "server_pin"},
		{"missing tcp", "server = \"203.0.113.10:7000\"\nkey = \"" + key + "\"\nserver_pin = \"" + pin + "\"\nudp = []\n", "tcp"},
		{"missing udp", "server = \"203.0.113.10:7000\"\nkey = \"" + key + "\"\nserver_pin = \"" + pin + "\"\ntcp = []\n", "udp"},
		{"bad server no port", clientTOML("203.0.113.10", key, pin, "", "[]", "[]"), "server"},
		{"bad server scheme", clientTOML("http://203.0.113.10:7000", key, pin, "", "[]", "[]"), "server"},
		{"bad server port zero", clientTOML("203.0.113.10:0", key, pin, "", "[]", "[]"), "server"},
		{"bad server port too big", clientTOML("203.0.113.10:65536", key, pin, "", "[]", "[]"), "server"},
		{"bad server empty host", clientTOML(":7000", key, pin, "", "[]", "[]"), "server"},
		{"bad server space", clientTOML("bad host:7000", key, pin, "", "[]", "[]"), "server"},
		{"bad server numeric ip", clientTOML("999.999.999.999:7000", key, pin, "", "[]", "[]"), "server"},
		{"bad key", clientTOML("203.0.113.10:7000", "", pin, "", "[]", "[]"), "key"},
		{"placeholder key", clientTOML("203.0.113.10:7000", "<双方填写相同的随机密钥>", pin, "", "[]", "[]"), "key"},
		{"bad pin placeholder", clientTOML("203.0.113.10:7000", key, "<服务端初始化时输出的公钥指纹>", "", "[]", "[]"), "server_pin"},
		{"bad pin short", clientTOML("203.0.113.10:7000", key, "abcd", "", "[]", "[]"), "server_pin"},
		{"bad pin nonhex", clientTOML("203.0.113.10:7000", key, strings.Repeat("zz", 32), "", "[]", "[]"), "server_pin"},
		{"bad bind hostname", clientTOML("203.0.113.10:7000", key, pin, "localhost", "[]", "[]"), "bind"},
		{"bad bind empty", clientTOML("203.0.113.10:7000", key, pin, "", "[]", "[]") + "bind = \"\"\n", "bind"},
		{"mapping malformed", clientTOML("203.0.113.10:7000", key, pin, "", `["2222"]`, "[]"), "tcp[0]"},
		{"mapping extra colon", clientTOML("203.0.113.10:7000", key, pin, "", `["22:22:22"]`, "[]"), "tcp[0]"},
		{"mapping local zero", clientTOML("203.0.113.10:7000", key, pin, "", `["0:22"]`, "[]"), "tcp[0]"},
		{"mapping local too big", clientTOML("203.0.113.10:7000", key, pin, "", `["65536:22"]`, "[]"), "tcp[0]"},
		{"mapping target zero", clientTOML("203.0.113.10:7000", key, pin, "", `["2222:0"]`, "[]"), "tcp[0]"},
		{"mapping spaces", clientTOML("203.0.113.10:7000", key, pin, "", `[" 2222:22"]`, "[]"), "tcp[0]"},
		{"mapping negative", clientTOML("203.0.113.10:7000", key, pin, "", `["-1:22"]`, "[]"), "tcp[0]"},
		{"mapping alphabet", clientTOML("203.0.113.10:7000", key, pin, "", `["abc:22"]`, "[]"), "tcp[0]"},
		{"duplicate tcp local", clientTOML("203.0.113.10:7000", key, pin, "", `["2222:22", "2222:23"]`, "[]"), "tcp[1]"},
		{"duplicate udp local", clientTOML("203.0.113.10:7000", key, pin, "", "[]", `["9000:1", "9000:2"]`), "udp[1]"},
		{"tcp wrong type", clientTOML("203.0.113.10:7000", key, pin, "", `"2222:22"`, "[]"), "tcp"},
		{"udp wrong element type", clientTOML("203.0.113.10:7000", key, pin, "", "[]", "[9000]"), "udp"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfigFile(t, "client.toml", tc.toml)
			_, err := LoadClient(path)
			if err == nil {
				t.Fatal("LoadClient succeeded, want error")
			}
			var cfgErr *Error
			if !errors.As(err, &cfgErr) {
				t.Fatalf("error type = %T (%v), want *config.Error", err, err)
			}
			if cfgErr.Path != path {
				t.Fatalf("error path = %q, want %q", cfgErr.Path, path)
			}
			if cfgErr.Field != tc.field {
				t.Fatalf("error field = %q, want %q (error: %v)", cfgErr.Field, tc.field, err)
			}
			if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("error message %q must contain path and field", err.Error())
			}
		})
	}
}

func TestLoadServerListenLists(t *testing.T) {
	key := b64Key(t)
	content := "listen = [\"127.0.0.1:7000\", \"[::1]:7000\"]\n" +
		"listen_tcp = [\"0.0.0.0:7000\", \"[::]:7000\"]\n" +
		"key = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n"
	path := writeConfigFile(t, "multi.toml", content)
	cfg, err := LoadServer(path)
	if err != nil {
		t.Fatalf("LoadServer multi listen: %v", err)
	}
	if len(cfg.Listen) != 2 || cfg.Listen[0] != "127.0.0.1:7000" || cfg.Listen[1] != "[::1]:7000" {
		t.Fatalf("Listen = %v", cfg.Listen)
	}
	if len(cfg.ListenTCP) != 2 || cfg.ListenTCP[0] != "0.0.0.0:7000" || cfg.ListenTCP[1] != "[::]:7000" {
		t.Fatalf("ListenTCP = %v", cfg.ListenTCP)
	}

	// TCP-only server: listen_tcp without listen is valid.
	content = "listen_tcp = \"127.0.0.1:7000\"\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n"
	path = writeConfigFile(t, "tcp-only.toml", content)
	cfg, err = LoadServer(path)
	if err != nil {
		t.Fatalf("LoadServer TCP-only: %v", err)
	}
	if len(cfg.Listen) != 0 || len(cfg.ListenTCP) != 1 || cfg.ListenTCP[0] != "127.0.0.1:7000" {
		t.Fatalf("TCP-only config = %+v", cfg)
	}

	errCases := []struct {
		name  string
		toml  string
		field string
	}{
		{"empty listen and listen_tcp lists", "listen = []\nlisten_tcp = []\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n", "listen"},
		{"listen_tcp hostname", "listen_tcp = \"localhost:7000\"\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n", "listen_tcp"},
		{"listen_tcp array hostname", "listen_tcp = [\"127.0.0.1:7000\", \"localhost:7001\"]\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n", "listen_tcp[1]"},
		{"listen_tcp bad port", "listen_tcp = \"127.0.0.1:0\"\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n", "listen_tcp"},
		{"listen_tcp wrong type", "listen_tcp = 7000\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n", "listen_tcp"},
		{"listen duplicate", "listen = [\"127.0.0.1:7000\", \"127.0.0.1:7000\"]\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n", "listen[1]"},
		{"listen_tcp duplicate", "listen_tcp = [\"[::]:7000\", \"[::]:7000\"]\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n", "listen_tcp[1]"},
		{"listen array bad element type", "listen = [\"127.0.0.1:7000\", 7001]\nkey = \"" + key + "\"\nallow_tcp = []\nallow_udp = []\n", "listen"},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfigFile(t, "bad.toml", tc.toml)
			_, err := LoadServer(path)
			if err == nil {
				t.Fatal("LoadServer succeeded, want error")
			}
			var cfgErr *Error
			if !errors.As(err, &cfgErr) {
				t.Fatalf("error type = %T, want *config.Error", err)
			}
			if cfgErr.Field != tc.field {
				t.Fatalf("error field = %q, want %q (error: %v)", cfgErr.Field, tc.field, err)
			}
		})
	}
}

func TestLoadClientTransportAndBindLists(t *testing.T) {
	key := b64Key(t)
	pin := validPin(t)
	content := clientTOML("203.0.113.10:7000", key, pin, "", `[]`, `[]`) +
		"transport = \"tcp\"\nbind = [\"127.0.0.1\", \"::1\"]\n"
	path := writeConfigFile(t, "tcp.toml", content)
	cfg, err := LoadClient(path)
	if err != nil {
		t.Fatalf("LoadClient TCP transport/bind array: %v", err)
	}
	if cfg.Transport != TransportTCP {
		t.Fatalf("Transport = %q, want tcp", cfg.Transport)
	}
	if len(cfg.Bind) != 2 || cfg.Bind[0] != "127.0.0.1" || cfg.Bind[1] != "::1" {
		t.Fatalf("Bind = %v", cfg.Bind)
	}

	// Omitted transport defaults to quic.
	path = writeConfigFile(t, "default-transport.toml", clientTOML("203.0.113.10:7000", key, pin, "", `[]`, `[]`))
	cfg, err = LoadClient(path)
	if err != nil {
		t.Fatalf("LoadClient default transport: %v", err)
	}
	if cfg.Transport != TransportQUIC {
		t.Fatalf("default Transport = %q, want quic", cfg.Transport)
	}

	errCases := []struct {
		name  string
		toml  string
		field string
	}{
		{"bad transport value", clientTOML("203.0.113.10:7000", key, pin, "", `[]`, `[]`) + "transport = \"udp\"\n", "transport"},
		{"transport wrong type", clientTOML("203.0.113.10:7000", key, pin, "", `[]`, `[]`) + "transport = 1\n", "transport"},
		{"bind empty array", clientTOML("203.0.113.10:7000", key, pin, "", `[]`, `[]`) + "bind = []\n", "bind"},
		{"bind array bad entry", clientTOML("203.0.113.10:7000", key, pin, "", `[]`, `[]`) + "bind = [\"127.0.0.1\", \"localhost\"]\n", "bind[1]"},
		{"bind duplicate", clientTOML("203.0.113.10:7000", key, pin, "", `[]`, `[]`) + "bind = [\"127.0.0.1\", \"127.0.0.1\"]\n", "bind[1]"},
		{"bind duplicate v4-mapped", clientTOML("203.0.113.10:7000", key, pin, "", `[]`, `[]`) + "bind = [\"127.0.0.1\", \"::ffff:127.0.0.1\"]\n", "bind[1]"},
		{"bind wrong type", clientTOML("203.0.113.10:7000", key, pin, "", `[]`, `[]`) + "bind = 123\n", "bind"},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfigFile(t, "bad-client.toml", tc.toml)
			_, err := LoadClient(path)
			if err == nil {
				t.Fatal("LoadClient succeeded, want error")
			}
			var cfgErr *Error
			if !errors.As(err, &cfgErr) {
				t.Fatalf("error type = %T, want *config.Error", err)
			}
			if cfgErr.Field != tc.field {
				t.Fatalf("error field = %q, want %q (error: %v)", cfgErr.Field, tc.field, err)
			}
		})
	}
}

func TestExamplePlaceholdersRejected(t *testing.T) {
	examples := []struct {
		file  string
		field string
	}{
		{"../../examples/server.toml.example", "key"},
		{"../../examples/client.toml.example", "key"},
		{"../../dst-config/server.toml.example", "key"},
		{"../../dst-config/client.toml.example", "server"},
	}
	for _, ex := range examples {
		path := filepath.Clean(ex.file)
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("example file %s missing: %v", path, err)
		}
		_, err := LoadServer(path)
		if strings.Contains(ex.file, "client") {
			_, err = LoadClient(path)
		}
		if err == nil {
			t.Fatalf("placeholder example %s loaded successfully", path)
		}
		if !strings.Contains(err.Error(), ex.field) {
			t.Fatalf("example error %v should mention field %s", err, ex.field)
		}
	}
}
