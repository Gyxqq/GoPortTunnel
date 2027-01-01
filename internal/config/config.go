// Package config loads and validates server.toml and client.toml.
package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"

	"goporttunnel/internal/auth"
)

const (
	ServerFileName = "server.toml"
	ClientFileName = "client.toml"
	ServerCertFile = "server-cert.pem"
	ServerKeyFile  = "server-key.pem"

	DefaultBind = "127.0.0.1"

	// TransportQUIC selects the QUIC over UDP tunnel transport (default).
	TransportQUIC = "quic"
	// TransportTCP selects the TLS 1.3 over TCP tunnel transport.
	TransportTCP = "tcp"
)

// Error is a configuration error that names the file and field at fault.
type Error struct {
	Path  string
	Field string
	Msg   string
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s: field %s: %s", e.Path, e.Field, e.Msg)
}

// Mapping maps a local listening port to a server-side target port. The
// target host is always the server's 127.0.0.1 and is not configurable.
type Mapping struct {
	LocalPort  uint16
	TargetPort uint16
}

// ServerConfig is the validated server.toml content. Listen holds the
// UDP/QUIC tunnel endpoints and ListenTCP the TCP/TLS tunnel endpoints; each
// list may be empty, but at least one endpoint across both lists is required.
type ServerConfig struct {
	Listen    []string
	ListenTCP []string
	Key       auth.Key
	AllowTCP  []uint16
	AllowUDP  []uint16
}

// ClientConfig is the validated client.toml content. Bind lists every local
// IP address on which each TCP and UDP mapping is bound.
type ClientConfig struct {
	Server    string
	Transport string
	Key       auth.Key
	ServerPin auth.Pin
	Bind      []string
	TCP       []Mapping
	UDP       []Mapping
}

type parsedFile struct {
	path string
	raw  map[string]toml.Primitive
	md   toml.MetaData
}

func decodeFile(path string) (*parsedFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: read config: %w", path, err)
	}
	var raw map[string]toml.Primitive
	md, err := toml.Decode(string(data), &raw)
	if err != nil {
		return nil, fmt.Errorf("%s: parse TOML: %w", path, err)
	}
	return &parsedFile{path: path, raw: raw, md: md}, nil
}

func (p *parsedFile) checkUnknown(allowed ...string) error {
	set := make(map[string]struct{}, len(allowed))
	for _, k := range allowed {
		set[k] = struct{}{}
	}
	var unknown []string
	for k := range p.raw {
		if _, ok := set[k]; !ok {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	return &Error{Path: p.path, Field: unknown[0], Msg: "unknown field"}
}

func (p *parsedFile) has(field string) bool {
	_, ok := p.raw[field]
	return ok
}

func (p *parsedFile) missing(field string) error {
	return &Error{Path: p.path, Field: field, Msg: "missing required field"}
}

func (p *parsedFile) errf(field, format string, args ...any) error {
	return &Error{Path: p.path, Field: field, Msg: fmt.Sprintf(format, args...)}
}

func (p *parsedFile) decodeField(field string, dst any) error {
	prim, ok := p.raw[field]
	if !ok {
		return p.missing(field)
	}
	if err := p.md.PrimitiveDecode(prim, dst); err != nil {
		return p.errf(field, "invalid value: %v", err)
	}
	return nil
}

func (p *parsedFile) stringField(field string) (string, error) {
	if !p.has(field) {
		return "", p.missing(field)
	}
	var s string
	if err := p.decodeField(field, &s); err != nil {
		return "", err
	}
	return s, nil
}

// LoadServer reads and validates server.toml.
func LoadServer(path string) (*ServerConfig, error) {
	p, err := decodeFile(path)
	if err != nil {
		return nil, err
	}
	if err := p.checkUnknown("listen", "listen_tcp", "key", "allow_tcp", "allow_udp"); err != nil {
		return nil, err
	}
	listen, err := p.listenListField("listen")
	if err != nil {
		return nil, err
	}
	listenTCP, err := p.listenListField("listen_tcp")
	if err != nil {
		return nil, err
	}
	if len(listen) == 0 && len(listenTCP) == 0 {
		if !p.has("listen") && !p.has("listen_tcp") {
			return nil, p.missing("listen")
		}
		return nil, p.errf("listen", "must configure at least one listen or listen_tcp address")
	}
	keyStr, err := p.stringField("key")
	if err != nil {
		return nil, err
	}
	key, err := auth.ParseKey(keyStr)
	if err != nil {
		return nil, p.errf("key", "%v", err)
	}
	allowTCP, err := p.portListField("allow_tcp")
	if err != nil {
		return nil, err
	}
	allowUDP, err := p.portListField("allow_udp")
	if err != nil {
		return nil, err
	}
	return &ServerConfig{
		Listen:    listen,
		ListenTCP: listenTCP,
		Key:       key,
		AllowTCP:  allowTCP,
		AllowUDP:  allowUDP,
	}, nil
}

// stringOrListField reads a TOML field that may be either a single string or
// an array of strings.
func (p *parsedFile) stringOrListField(field string) (values []string, present, isArray bool, err error) {
	if !p.has(field) {
		return nil, false, false, nil
	}
	prim := p.raw[field]
	var single string
	if serr := p.md.PrimitiveDecode(prim, &single); serr == nil {
		return []string{single}, true, false, nil
	}
	var list []string
	if lerr := p.md.PrimitiveDecode(prim, &list); lerr == nil {
		return list, true, true, nil
	} else {
		return nil, true, false, p.errf(field, "invalid value: %v", lerr)
	}
}

// listenListField validates one listen or listen_tcp field, which may be a
// string or an array of address strings. Array entries are reported as
// field[i].
func (p *parsedFile) listenListField(field string) ([]string, error) {
	values, present, isArray, err := p.stringOrListField(field)
	if err != nil || !present {
		return nil, err
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for i, addr := range values {
		itemField := field
		if isArray {
			itemField = fmt.Sprintf("%s[%d]", field, i)
		}
		canonical, err := validateListenAddr(p.path, itemField, addr)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[canonical]; dup {
			return nil, &Error{Path: p.path, Field: itemField, Msg: fmt.Sprintf("duplicate listen address %q", addr)}
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}
	return out, nil
}

func (p *parsedFile) portListField(field string) ([]uint16, error) {
	if !p.has(field) {
		return nil, p.missing(field)
	}
	var raw []int64
	if err := p.decodeField(field, &raw); err != nil {
		return nil, err
	}
	if len(raw) > 1024 {
		return nil, p.errf(field, "too many ports (maximum 1024)")
	}
	ports := make([]uint16, 0, len(raw))
	seen := make(map[uint16]struct{}, len(raw))
	for i, v := range raw {
		if v < 1 || v > 65535 {
			return nil, p.errf(field, "entry %d (%d) is outside 1-65535", i, v)
		}
		port := uint16(v)
		if _, dup := seen[port]; dup {
			return nil, p.errf(field, "entry %d duplicates port %d", i, port)
		}
		seen[port] = struct{}{}
		ports = append(ports, port)
	}
	return ports, nil
}

// validateListenAddr validates an IP:port address and returns its canonical
// net.JoinHostPort form.
func validateListenAddr(path, field, addr string) (string, error) {
	fail := func(msg string) (string, error) {
		return "", &Error{Path: path, Field: field, Msg: msg}
	}
	if addr == "" || strings.TrimSpace(addr) != addr {
		return fail("must be an IP:port address without surrounding whitespace")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fail("must be an IP:port address: " + err.Error())
	}
	ip := net.ParseIP(host)
	if host == "" || ip == nil {
		return fail("host must be an IP address (not a hostname)")
	}
	port, err := parsePort(portStr)
	if err != nil {
		return fail("port " + err.Error())
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), nil
}

// LoadClient reads and validates client.toml.
func LoadClient(path string) (*ClientConfig, error) {
	p, err := decodeFile(path)
	if err != nil {
		return nil, err
	}
	if err := p.checkUnknown("server", "key", "server_pin", "transport", "bind", "tcp", "udp"); err != nil {
		return nil, err
	}
	transport := TransportQUIC
	if p.has("transport") {
		transport, err = p.stringField("transport")
		if err != nil {
			return nil, err
		}
		if transport != TransportQUIC && transport != TransportTCP {
			return nil, p.errf("transport", "must be %q or %q", TransportQUIC, TransportTCP)
		}
	}
	server, err := p.stringField("server")
	if err != nil {
		return nil, err
	}
	if err := validateServerEndpoint(p.path, server); err != nil {
		return nil, err
	}
	keyStr, err := p.stringField("key")
	if err != nil {
		return nil, err
	}
	key, err := auth.ParseKey(keyStr)
	if err != nil {
		return nil, p.errf("key", "%v", err)
	}
	pinStr, err := p.stringField("server_pin")
	if err != nil {
		return nil, err
	}
	pin, err := auth.ParsePin(pinStr)
	if err != nil {
		return nil, p.errf("server_pin", "%v", err)
	}
	bind := []string{DefaultBind}
	if p.has("bind") {
		bind, err = p.bindListField("bind")
		if err != nil {
			return nil, err
		}
	}
	tcpMaps, err := p.mappingField("tcp")
	if err != nil {
		return nil, err
	}
	udpMaps, err := p.mappingField("udp")
	if err != nil {
		return nil, err
	}
	return &ClientConfig{
		Server:    server,
		Transport: transport,
		Key:       key,
		ServerPin: pin,
		Bind:      bind,
		TCP:       tcpMaps,
		UDP:       udpMaps,
	}, nil
}

// bindListField validates a bind field, which may be a single IP string or an
// array of IP strings.
func (p *parsedFile) bindListField(field string) ([]string, error) {
	values, present, isArray, err := p.stringOrListField(field)
	if err != nil {
		return nil, err
	}
	if !present || len(values) == 0 {
		return nil, p.errf(field, "must contain at least one IP address")
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for i, value := range values {
		itemField := field
		if isArray {
			itemField = fmt.Sprintf("%s[%d]", field, i)
		}
		ip := net.ParseIP(value)
		if value == "" || ip == nil {
			return nil, &Error{Path: p.path, Field: itemField, Msg: "must be an IP address"}
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		canonical := ip.String()
		if _, dup := seen[canonical]; dup {
			return nil, &Error{Path: p.path, Field: itemField, Msg: fmt.Sprintf("duplicate bind IP %q", value)}
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}
	return out, nil
}

func validateServerEndpoint(path, addr string) error {
	fail := func(msg string) error {
		return &Error{Path: path, Field: "server", Msg: msg}
	}
	if addr == "" || strings.TrimSpace(addr) != addr {
		return fail("must be a host:port address without surrounding whitespace")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fail("must be a host:port address: " + err.Error())
	}
	if host == "" {
		return fail("host must not be empty")
	}
	if net.ParseIP(host) == nil {
		if strings.ContainsAny(host, " /\\@?#") {
			return fail("invalid host")
		}
		if isNumericDots(host) {
			return fail("invalid IP address")
		}
		if !validHostname(host) {
			return fail("invalid host")
		}
	}
	if _, err := parsePort(portStr); err != nil {
		return fail("port " + err.Error())
	}
	return nil
}

func isNumericDots(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

func validHostname(host string) bool {
	if len(host) > 253 {
		return false
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for j := range len(label) {
			c := label[j]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func (p *parsedFile) mappingField(field string) ([]Mapping, error) {
	if !p.has(field) {
		return nil, p.missing(field)
	}
	var entries []string
	if err := p.decodeField(field, &entries); err != nil {
		return nil, err
	}
	if len(entries) > 1024 {
		return nil, p.errf(field, "too many mappings (maximum 1024)")
	}
	seen := make(map[uint16]struct{}, len(entries))
	mappings := make([]Mapping, 0, len(entries))
	for i, entry := range entries {
		itemField := fmt.Sprintf("%s[%d]", field, i)
		localStr, targetStr, ok := strings.Cut(entry, ":")
		if !ok || strings.Contains(targetStr, ":") {
			return nil, &Error{Path: p.path, Field: itemField, Msg: "must have the form local_port:server_port"}
		}
		localPort, err := parsePort(localStr)
		if err != nil {
			return nil, &Error{Path: p.path, Field: itemField, Msg: "local port " + err.Error()}
		}
		targetPort, err := parsePort(targetStr)
		if err != nil {
			return nil, &Error{Path: p.path, Field: itemField, Msg: "server port " + err.Error()}
		}
		if _, dup := seen[localPort]; dup {
			return nil, &Error{Path: p.path, Field: itemField, Msg: fmt.Sprintf("duplicate local listen port %d for %s", localPort, field)}
		}
		seen[localPort] = struct{}{}
		mappings = append(mappings, Mapping{LocalPort: localPort, TargetPort: targetPort})
	}
	return mappings, nil
}

func parsePort(s string) (uint16, error) {
	if s == "" {
		return 0, errors.New("must not be empty")
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("%q must be a decimal port number", s)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("%q is outside 1-65535", s)
	}
	return uint16(n), nil
}
