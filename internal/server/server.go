// Package server implements the QUIC tunnel server runtime.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"goporttunnel/internal/config"
	"goporttunnel/internal/logx"
	"goporttunnel/internal/protocol"
)

const (
	// DefaultAuthTimeout is the time allowed from connection acceptance until
	// the authentication frame is verified.
	DefaultAuthTimeout = 5 * time.Second
	// DefaultDialTimeout bounds each TCP dial to 127.0.0.1:targetPort.
	DefaultDialTimeout = 5 * time.Second
	// DefaultUDPIdleTimeout is the UDP session idle timeout (both ends).
	DefaultUDPIdleTimeout = 60 * time.Second
	// DefaultMaxTCPStreams is the per-tunnel concurrent TCP stream limit.
	DefaultMaxTCPStreams = 256
	// DefaultMaxUDPSessions is the per-tunnel concurrent UDP session limit.
	DefaultMaxUDPSessions = 128

	handshakeIdleTimeout = 5 * time.Second
	maxIdleTimeout       = 30 * time.Second
	keepAlivePeriod      = 10 * time.Second
	authRejectGrace      = 2 * time.Second
	tcpRequestTimeout    = 10 * time.Second
	frameWriteTimeout    = 5 * time.Second
	rateLimitInterval    = 5 * time.Second
	rateLimitEntries     = 1024
)

// Options tunes server runtime behavior. Zero values select defaults.
type Options struct {
	Logger         *log.Logger
	AuthTimeout    time.Duration
	DialTimeout    time.Duration
	UDPIdleTimeout time.Duration
	MaxTCPStreams  int
	MaxUDPSessions int
}

func (o Options) withDefaults() Options {
	if o.Logger == nil {
		o.Logger = log.New(io.Discard, "", 0)
	}
	if o.AuthTimeout <= 0 {
		o.AuthTimeout = DefaultAuthTimeout
	}
	if o.DialTimeout <= 0 {
		o.DialTimeout = DefaultDialTimeout
	}
	if o.UDPIdleTimeout <= 0 {
		o.UDPIdleTimeout = DefaultUDPIdleTimeout
	}
	if o.MaxTCPStreams <= 0 {
		o.MaxTCPStreams = DefaultMaxTCPStreams
	}
	if o.MaxUDPSessions <= 0 {
		o.MaxUDPSessions = DefaultMaxUDPSessions
	}
	return o
}

type serverStats struct {
	authFailures   atomic.Uint64
	forbiddenDrops atomic.Uint64
	malformedDrops atomic.Uint64
	limitDrops     atomic.Uint64
	oversizeDrops  atomic.Uint64
	unknownDrops   atomic.Uint64
	writeDrops     atomic.Uint64
	dialFailures   atomic.Uint64
}

// Stats is a snapshot of server-side counters.
type Stats struct {
	AuthFailures   uint64
	ForbiddenDrops uint64
	MalformedDrops uint64
	LimitDrops     uint64
	OversizeDrops  uint64
	UnknownDrops   uint64
	WriteDrops     uint64
	DialFailures   uint64
}

// Server holds validated server configuration and runtime dependencies.
type Server struct {
	cfg           config.ServerConfig
	tlsConfig     *tls.Config
	opts          Options
	logger        *log.Logger
	limiter       *logx.Limiter
	allowTCP      map[uint16]struct{}
	allowUDP      map[uint16]struct{}
	authOKPayload []byte
	stats         serverStats
}

// New creates a tunnel server. cfg must already be validated by config.LoadServer.
func New(cfg config.ServerConfig, tlsConfig *tls.Config, opts Options) (*Server, error) {
	if tlsConfig == nil || len(tlsConfig.Certificates) == 0 {
		return nil, errors.New("server TLS configuration must contain a certificate")
	}
	opts = opts.withDefaults()
	allowTCP := make(map[uint16]struct{}, len(cfg.AllowTCP))
	for _, p := range cfg.AllowTCP {
		if p == 0 {
			return nil, errors.New("allow_tcp contains port 0")
		}
		allowTCP[p] = struct{}{}
	}
	allowUDP := make(map[uint16]struct{}, len(cfg.AllowUDP))
	for _, p := range cfg.AllowUDP {
		if p == 0 {
			return nil, errors.New("allow_udp contains port 0")
		}
		allowUDP[p] = struct{}{}
	}
	payload, err := protocol.EncodeAllowLists(cfg.AllowTCP, cfg.AllowUDP)
	if err != nil {
		return nil, fmt.Errorf("encode allow-lists: %w", err)
	}
	return &Server{
		cfg:           cfg,
		tlsConfig:     tlsConfig,
		opts:          opts,
		logger:        opts.Logger,
		limiter:       logx.NewLimiter(rateLimitInterval, rateLimitEntries),
		allowTCP:      allowTCP,
		allowUDP:      allowUDP,
		authOKPayload: payload,
	}, nil
}

// Stats returns a snapshot of server counters.
func (s *Server) Stats() Stats {
	return Stats{
		AuthFailures:   s.stats.authFailures.Load(),
		ForbiddenDrops: s.stats.forbiddenDrops.Load(),
		MalformedDrops: s.stats.malformedDrops.Load(),
		LimitDrops:     s.stats.limitDrops.Load(),
		OversizeDrops:  s.stats.oversizeDrops.Load(),
		UnknownDrops:   s.stats.unknownDrops.Load(),
		WriteDrops:     s.stats.writeDrops.Load(),
		DialFailures:   s.stats.dialFailures.Load(),
	}
}

func (s *Server) quicConfig() *quic.Config {
	maxStreams := int64(2*s.opts.MaxTCPStreams + 16)
	return &quic.Config{
		HandshakeIdleTimeout:  handshakeIdleTimeout,
		MaxIdleTimeout:        maxIdleTimeout,
		KeepAlivePeriod:       keepAlivePeriod,
		EnableDatagrams:       true,
		Allow0RTT:             false,
		MaxIncomingStreams:    maxStreams,
		MaxIncomingUniStreams: -1,
	}
}

// Endpoint is a bound QUIC listener ready to serve.
type Endpoint struct {
	srv       *Server
	udpConn   *net.UDPConn
	transport *quic.Transport
	listener  *quic.Listener
}

// Listen binds the configured IP and UDP port and prepares the QUIC listener.
func (s *Server) Listen() (*Endpoint, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", s.cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("resolve listen address %q: %w", s.cfg.Listen, err)
	}
	if udpAddr.IP == nil {
		return nil, fmt.Errorf("listen address %q does not contain an IP", s.cfg.Listen)
	}
	network := "udp4"
	if udpAddr.IP.To4() == nil {
		network = "udp6"
	}
	udpConn, err := net.ListenUDP(network, udpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen UDP on %s: %w", s.cfg.Listen, err)
	}
	tr := &quic.Transport{Conn: udpConn}
	ln, err := tr.Listen(s.tlsConfig, s.quicConfig())
	if err != nil {
		_ = tr.Close()
		_ = udpConn.Close()
		return nil, fmt.Errorf("listen QUIC on %s: %w", s.cfg.Listen, err)
	}
	return &Endpoint{srv: s, udpConn: udpConn, transport: tr, listener: ln}, nil
}

// Addr returns the actual bound UDP address.
func (e *Endpoint) Addr() net.Addr {
	return e.listener.Addr()
}

// Serve accepts QUIC connections until ctx is canceled or an accept error
// occurs. On shutdown listener, active tunnels, and the UDP socket are closed
// before Serve returns.
func (e *Endpoint) Serve(ctx context.Context) error {
	var wg sync.WaitGroup
	var mu sync.Mutex
	tunnels := make(map[*serverTunnel]struct{})
	var acceptErr error

	for {
		conn, err := e.listener.Accept(ctx)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, quic.ErrServerClosed) {
				acceptErr = err
			}
			break
		}
		t := newServerTunnel(e.srv, conn)
		mu.Lock()
		tunnels[t] = struct{}{}
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				mu.Lock()
				delete(tunnels, t)
				mu.Unlock()
			}()
			t.run()
		}()
	}

	// Stop accepting new connections and handshakes first.
	_ = e.listener.Close()

	mu.Lock()
	active := make([]*serverTunnel, 0, len(tunnels))
	for t := range tunnels {
		active = append(active, t)
	}
	mu.Unlock()
	for _, t := range active {
		t.fail(appCodeServerShutdown, "server shutting down")
	}

	wg.Wait()
	_ = e.transport.Close()
	_ = e.udpConn.Close()

	if acceptErr != nil {
		return fmt.Errorf("accept QUIC connection: %w", acceptErr)
	}
	return nil
}
