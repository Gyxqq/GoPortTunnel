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

	"goporttunnel/internal/auth"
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
	tcpTLSConfig  *tls.Config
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
	if len(cfg.Listen) == 0 && len(cfg.ListenTCP) == 0 {
		return nil, errors.New("server configuration must contain at least one listen or listen_tcp address")
	}
	tcpTLSConfig := tlsConfig.Clone()
	tcpTLSConfig.NextProtos = []string{auth.ALPNTCP}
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
		tcpTLSConfig:  tcpTLSConfig,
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

type quicEndpoint struct {
	addr      string
	udpConn   *net.UDPConn
	transport *quic.Transport
	listener  *quic.Listener
}

type tcpEndpoint struct {
	addr string
	ln   *net.TCPListener
}

// activeTunnel is implemented by both QUIC and TCP transport tunnels so
// Endpoint.Serve can shut them all down on exit or shutdown.
type activeTunnel interface {
	run()
	shutdown()
}

// Endpoint holds all bound QUIC/UDP and TCP/TLS listeners ready to serve.
type Endpoint struct {
	srv   *Server
	quic  []*quicEndpoint
	tcp   []*tcpEndpoint
	addrs []net.Addr
}

// Listen binds every configured listen (UDP/QUIC) and listen_tcp (TCP/TLS)
// address. If any bind fails, all previously bound sockets are closed and an
// error naming the failing address is returned.
func (s *Server) Listen() (*Endpoint, error) {
	ep := &Endpoint{srv: s}
	for _, listen := range s.cfg.Listen {
		q, err := s.listenQUIC(listen)
		if err != nil {
			ep.closeListeners()
			ep.closeResources()
			return nil, err
		}
		ep.quic = append(ep.quic, q)
		ep.addrs = append(ep.addrs, q.listener.Addr())
	}
	for _, listen := range s.cfg.ListenTCP {
		t, err := s.listenTCP(listen)
		if err != nil {
			ep.closeListeners()
			ep.closeResources()
			return nil, err
		}
		ep.tcp = append(ep.tcp, t)
		ep.addrs = append(ep.addrs, t.ln.Addr())
	}
	if len(ep.addrs) == 0 {
		return nil, errors.New("no listen addresses configured")
	}
	return ep, nil
}

func (s *Server) listenQUIC(listen string) (*quicEndpoint, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		return nil, fmt.Errorf("resolve listen address %q: %w", listen, err)
	}
	if udpAddr.IP == nil {
		return nil, fmt.Errorf("listen address %q does not contain an IP", listen)
	}
	network := "udp4"
	if udpAddr.IP.To4() == nil {
		network = "udp6"
	}
	udpConn, err := net.ListenUDP(network, udpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen UDP on %s: %w", listen, err)
	}
	tr := &quic.Transport{Conn: udpConn}
	ln, err := tr.Listen(s.tlsConfig, s.quicConfig())
	if err != nil {
		_ = tr.Close()
		_ = udpConn.Close()
		return nil, fmt.Errorf("listen QUIC on %s: %w", listen, err)
	}
	return &quicEndpoint{addr: listen, udpConn: udpConn, transport: tr, listener: ln}, nil
}

func (s *Server) listenTCP(listen string) (*tcpEndpoint, error) {
	tcpAddr, err := net.ResolveTCPAddr("tcp", listen)
	if err != nil {
		return nil, fmt.Errorf("resolve listen_tcp address %q: %w", listen, err)
	}
	if tcpAddr.IP == nil {
		return nil, fmt.Errorf("listen_tcp address %q does not contain an IP", listen)
	}
	network := "tcp4"
	if tcpAddr.IP.To4() == nil {
		network = "tcp6"
	}
	ln, err := net.ListenTCP(network, tcpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen TCP on %s: %w", listen, err)
	}
	return &tcpEndpoint{addr: listen, ln: ln}, nil
}

// Addr returns the first bound address.
func (e *Endpoint) Addr() net.Addr {
	if len(e.addrs) == 0 {
		return nil
	}
	return e.addrs[0]
}

// Addrs returns every bound address in configuration order (QUIC endpoints
// first, then TCP endpoints).
func (e *Endpoint) Addrs() []net.Addr {
	return append([]net.Addr(nil), e.addrs...)
}

func (e *Endpoint) closeListeners() {
	for _, q := range e.quic {
		_ = q.listener.Close()
	}
	for _, t := range e.tcp {
		_ = t.ln.Close()
	}
}

func (e *Endpoint) closeResources() {
	for _, q := range e.quic {
		_ = q.transport.Close()
		_ = q.udpConn.Close()
	}
	for _, t := range e.tcp {
		_ = t.ln.Close()
	}
}

// Serve accepts connections on all endpoints until ctx is canceled or an
// accept error occurs. On shutdown all listeners, active tunnels, and bound
// sockets are closed before Serve returns.
func (e *Endpoint) Serve(ctx context.Context) error {
	var acceptWG, tunnelWG sync.WaitGroup
	var mu sync.Mutex
	tunnels := make(map[activeTunnel]struct{})
	errCh := make(chan error, len(e.quic)+len(e.tcp))

	addTunnel := func(t activeTunnel) {
		mu.Lock()
		tunnels[t] = struct{}{}
		mu.Unlock()
		tunnelWG.Add(1)
		go func() {
			defer tunnelWG.Done()
			defer func() {
				mu.Lock()
				delete(tunnels, t)
				mu.Unlock()
			}()
			t.run()
		}()
	}

	for _, q := range e.quic {
		acceptWG.Add(1)
		go func(q *quicEndpoint) {
			defer acceptWG.Done()
			err := e.acceptQUIC(ctx, q, addTunnel)
			if err != nil {
				select {
				case errCh <- err:
				default:
				}
			}
		}(q)
	}
	for _, t := range e.tcp {
		acceptWG.Add(1)
		go func(t *tcpEndpoint) {
			defer acceptWG.Done()
			err := e.acceptTCP(ctx, t, addTunnel)
			if err != nil {
				select {
				case errCh <- err:
				default:
				}
			}
		}(t)
	}

	var acceptErr error
	select {
	case <-ctx.Done():
	case acceptErr = <-errCh:
	}

	// Stop accepting new connections and handshakes first.
	e.closeListeners()
	acceptWG.Wait()

	mu.Lock()
	active := make([]activeTunnel, 0, len(tunnels))
	for t := range tunnels {
		active = append(active, t)
	}
	mu.Unlock()
	for _, t := range active {
		t.shutdown()
	}
	tunnelWG.Wait()
	e.closeResources()
	return acceptErr
}

func (e *Endpoint) acceptQUIC(ctx context.Context, q *quicEndpoint, addTunnel func(activeTunnel)) error {
	for {
		conn, err := q.listener.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, quic.ErrServerClosed) {
				return nil
			}
			return fmt.Errorf("accept QUIC connection on %s: %w", q.addr, err)
		}
		addTunnel(newServerTunnel(e.srv, conn))
	}
}

func (e *Endpoint) acceptTCP(ctx context.Context, t *tcpEndpoint, addTunnel func(activeTunnel)) error {
	for {
		raw, err := t.ln.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("accept TCP connection on %s: %w", t.addr, err)
		}
		addTunnel(newServerTCPTunnel(e.srv, raw))
	}
}
