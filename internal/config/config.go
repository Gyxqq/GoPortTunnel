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

// ServerConfig is the validated server.toml content.
type ServerConfig struct {
	Listen   string
	Key      auth.Key
	AllowTCP []uint16
	AllowUDP []uint16
}

// ClientConfig is the validated client.toml content.
type ClientConfig struct {
	Server    string
	Key       auth.Key
	ServerPin auth.Pin
	Bind      string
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
	if err := p.checkUnknown("listen", "key", "allow_tcp", "allow_udp"); err != nil {
		return nil, err
	}
	listen, err := p.stringField("listen")
	if err != nil {
		return nil, err
	}
	if err := validateListen(p.path, listen); err != nil {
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
	allowTCP, err := p.portListField("allow_tcp")
	if err != nil {
		return nil, err
	}
	allowUDP, err := p.portListField("allow_udp")
	if err != nil {
		return nil, err
	}
	return &ServerConfig{
		Listen:   listen,
		Key:      key,
		AllowTCP: allowTCP,
		AllowUDP: allowUDP,
	}, nil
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

func validateListen(path, addr string) error {
	fail := func(msg string) error {
		return &Error{Path: path, Field: "listen", Msg: msg}
	}
	if addr == "" || strings.TrimSpace(addr) != addr {
		return fail("must be an IP:port address without surrounding whitespace")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fail("must be an IP:port address: " + err.Error())
	}
	if host == "" || net.ParseIP(host) == nil {
		return fail("host must be an IP address (not a hostname)")
	}
	if _, err := parsePort(portStr); err != nil {
		return fail("port " + err.Error())
	}
	return nil
}

// LoadClient reads and validates client.toml.
func LoadClient(path string) (*ClientConfig, error) {
	p, err := decodeFile(path)
	if err != nil {
		return nil, err
	}
	if err := p.checkUnknown("server", "key", "server_pin", "bind", "tcp", "udp"); err != nil {
		return nil, err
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
	bind := DefaultBind
	if p.has("bind") {
		bind, err = p.stringField("bind")
		if err != nil {
			return nil, err
		}
		if bind == "" || net.ParseIP(bind) == nil {
			return nil, p.errf("bind", "must be an IP address")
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
		Key:       key,
		ServerPin: pin,
		Bind:      bind,
		TCP:       tcpMaps,
		UDP:       udpMaps,
	}, nil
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
