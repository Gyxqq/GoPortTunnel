// Package client implements the QUIC tunnel client runtime, local listeners,
// reconnection backoff, and forwarding client side.
package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"goporttunnel/internal/auth"
	"goporttunnel/internal/config"
	"goporttunnel/internal/forward"
	"goporttunnel/internal/logx"
	"goporttunnel/internal/protocol"
)

const (
	// DefaultAuthTimeout bounds waiting for the server's authentication
	// response frame.
	DefaultAuthTimeout = 5 * time.Second
	// DefaultUDPIdleTimeout is the UDP session idle timeout.
	DefaultUDPIdleTimeout = 60 * time.Second
	// DefaultMaxTCPStreams is the per-tunnel concurrent TCP stream limit.
	DefaultMaxTCPStreams = 256
	// DefaultMaxUDPSessions is the per-tunnel concurrent UDP session limit.
	DefaultMaxUDPSessions = 128

	handshakeIdleTimeout = 5 * time.Second
	maxIdleTimeout       = 30 * time.Second
	keepAlivePeriod      = 10 * time.Second
	pingInterval         = 5 * time.Second
	controlReadTimeout   = 15 * time.Second
	frameWriteTimeout    = 5 * time.Second
	tcpHandshakeTimeout  = 10 * time.Second
	streamOpenTimeout    = 5 * time.Second
	rateLimitInterval    = 5 * time.Second
	rateLimitEntries     = 1024

	maxBackoff = 30 * time.Second
)

type clientStats struct {
	oversizeDrops  atomic.Uint64
	malformedDrops atomic.Uint64
	limitDrops     atomic.Uint64
	unknownDrops   atomic.Uint64
	writeDrops     atomic.Uint64
}

// Stats is a snapshot of client-side counters.
type Stats struct {
	OversizeDrops  uint64
	MalformedDrops uint64
	LimitDrops     uint64
	UnknownDrops   uint64
	WriteDrops     uint64
}

// Options tunes client runtime behavior. Zero values select defaults.
type Options struct {
	Logger         *log.Logger
	AuthTimeout    time.Duration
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

// Client is a tunnel client runtime. A Client should be used for one Run.
type Client struct {
	cfg     config.ClientConfig
	opts    Options
	logger  *log.Logger
	limiter *logx.Limiter
	stats   clientStats

	currentMu sync.RWMutex
	current   tunnel
}

// tunnel is implemented by both the QUIC and the TCP/TLS client tunnels.
type tunnel interface {
	doneCh() <-chan struct{}
	failure() error
	fail(error)
	shutdown()
	startLocalTCP(*net.TCPConn, uint16)
	forwardUDP(localPort, targetPort uint16, conn *net.UDPConn, src netip.AddrPort, datagram []byte) error
}

func (c *Client) setCurrent(t tunnel) {
	c.currentMu.Lock()
	c.current = t
	c.currentMu.Unlock()
}

func (c *Client) getCurrent() tunnel {
	c.currentMu.RLock()
	defer c.currentMu.RUnlock()
	return c.current
}

// New creates a tunnel client from a validated configuration.
func New(cfg config.ClientConfig, opts Options) (*Client, error) {
	opts = opts.withDefaults()
	if cfg.Transport == "" {
		cfg.Transport = config.TransportQUIC
	}
	if cfg.Transport != config.TransportQUIC && cfg.Transport != config.TransportTCP {
		return nil, fmt.Errorf("invalid transport %q", cfg.Transport)
	}
	if len(cfg.Bind) == 0 {
		cfg.Bind = []string{config.DefaultBind}
	}
	binds := make([]string, 0, len(cfg.Bind))
	seen := make(map[string]struct{}, len(cfg.Bind))
	for _, bind := range cfg.Bind {
		ip := net.ParseIP(bind)
		if ip == nil {
			return nil, fmt.Errorf("invalid bind IP %q", bind)
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		canonical := ip.String()
		if _, dup := seen[canonical]; dup {
			return nil, fmt.Errorf("duplicate bind IP %q", bind)
		}
		seen[canonical] = struct{}{}
		binds = append(binds, canonical)
	}
	cfg.Bind = binds
	return &Client{
		cfg:     cfg,
		opts:    opts,
		logger:  opts.Logger,
		limiter: logx.NewLimiter(rateLimitInterval, rateLimitEntries),
	}, nil
}

// Stats returns a snapshot of client counters.
func (c *Client) Stats() Stats {
	return Stats{
		OversizeDrops:  c.stats.oversizeDrops.Load(),
		MalformedDrops: c.stats.malformedDrops.Load(),
		LimitDrops:     c.stats.limitDrops.Load(),
		UnknownDrops:   c.stats.unknownDrops.Load(),
		WriteDrops:     c.stats.writeDrops.Load(),
	}
}

// PermanentError marks an error that must terminate the client instead of
// being retried (authentication, certificate pin, or configuration errors).
type PermanentError struct {
	Err error
}

func (e *PermanentError) Error() string {
	return e.Err.Error()
}

func (e *PermanentError) Unwrap() error {
	return e.Err
}

func permanent(err error) error {
	return &PermanentError{Err: err}
}

// IsPermanent reports whether err is a terminal client error.
func IsPermanent(err error) bool {
	var pe *PermanentError
	return errors.As(err, &pe)
}

// Run connects to the server, authenticates, opens local listeners after the
// server allow-list has been verified, and forwards traffic. Network failures
// are retried with 1, 2, 4, ... second backoff capped at 30 seconds plus
// jitter. Authentication, fingerprint, whitelist, and bind errors return
// immediately. Run returns nil when ctx is canceled.
func (c *Client) Run(ctx context.Context) error {
	var ls *listenerSet
	defer func() {
		if ls != nil {
			ls.stop()
		}
	}()

	attempt := 0
	for {
		if ctx.Err() != nil {
			return nil
		}
		t, err := c.connect(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if IsPermanent(err) {
				return err
			}
			delay := backoffDelay(attempt, rand.Float64())
			attempt++
			if ok, suppressed := c.limiter.Allow("connect-fail"); ok {
				c.logger.Printf("connect to %s failed: %v; retrying in %s (suppressed %d similar messages)", c.cfg.Server, err, delay, suppressed)
			}
			if !sleepCtx(ctx, delay) {
				return nil
			}
			continue
		}
		attempt = 0
		if ctx.Err() != nil {
			t.fail(ctx.Err())
			t.shutdown()
			return nil
		}
		if ls == nil {
			ls, err = c.bindListeners()
			if err != nil {
				t.fail(err)
				t.shutdown()
				return fmt.Errorf("bind local listeners: %w", err)
			}
			c.startListeners(ctx, ls)
		}
		c.setCurrent(t)
		c.logger.Printf("tunnel established to %s", c.cfg.Server)

		select {
		case <-ctx.Done():
			c.setCurrent(nil)
			t.fail(ctx.Err())
			t.shutdown()
			return nil
		case <-t.doneCh():
			c.setCurrent(nil)
			t.shutdown()
		}
		if ctx.Err() != nil {
			return nil
		}

		delay := backoffDelay(attempt, rand.Float64())
		attempt++
		if ok, suppressed := c.limiter.Allow("tunnel-lost"); ok {
			c.logger.Printf("tunnel to %s lost: %v; reconnecting in %s (suppressed %d similar messages)", c.cfg.Server, t.failure(), delay, suppressed)
		}
		if !sleepCtx(ctx, delay) {
			return nil
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func backoffBase(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if attempt >= 5 {
		// 2^5 = 32s, capped at 30s.
		return maxBackoff
	}
	d := time.Second << attempt
	if d > maxBackoff {
		return maxBackoff
	}
	return d
}

// backoffDelay returns the jittered delay for the given zero-based attempt.
// The base is 1, 2, 4, 8, 16, then 30 seconds; jitter scales it to 80%-100%
// of the base so the maximum never exceeds 30 seconds.
func backoffDelay(attempt int, jitter float64) time.Duration {
	if jitter < 0 {
		jitter = 0
	}
	if jitter > 1 {
		jitter = 1
	}
	base := backoffBase(attempt)
	d := time.Duration(float64(base) * (0.8 + 0.2*jitter))
	if d > maxBackoff {
		return maxBackoff
	}
	return d
}

func (c *Client) connect(ctx context.Context) (tunnel, error) {
	if c.cfg.Transport == config.TransportTCP {
		return c.connectTCP(ctx)
	}
	tlsCfg, verifyFailure := auth.ClientTLSConfig(c.cfg.ServerPin)
	qcfg := &quic.Config{
		HandshakeIdleTimeout:  handshakeIdleTimeout,
		MaxIdleTimeout:        maxIdleTimeout,
		KeepAlivePeriod:       keepAlivePeriod,
		EnableDatagrams:       true,
		Allow0RTT:             false,
		MaxIncomingStreams:    -1,
		MaxIncomingUniStreams: -1,
	}
	conn, err := quic.DialAddr(ctx, c.cfg.Server, tlsCfg, qcfg)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if verr := verifyFailure(); verr != nil {
			return nil, permanent(fmt.Errorf("server certificate verification failed: %w", verr))
		}
		return nil, fmt.Errorf("connect to %s: %w", c.cfg.Server, err)
	}

	closeConn := func() {
		_ = conn.CloseWithError(appCodeClientAbort, "authentication aborted")
	}

	if len(c.cfg.UDP) > 0 && !conn.ConnectionState().SupportsDatagrams.Remote {
		closeConn()
		return nil, permanent(errors.New("server does not support QUIC datagrams, but UDP mappings are configured"))
	}

	control, err := conn.OpenStreamSync(ctx)
	if err != nil {
		closeConn()
		return nil, fmt.Errorf("open control stream: %w", err)
	}
	if err := control.SetWriteDeadline(time.Now().Add(c.opts.AuthTimeout)); err != nil {
		closeConn()
		return nil, fmt.Errorf("set control write deadline: %w", err)
	}
	if err := protocol.WriteFrame(control, protocol.FrameAuth, c.cfg.Key[:]); err != nil {
		_ = control.SetWriteDeadline(time.Time{})
		closeConn()
		return nil, fmt.Errorf("send authentication request: %w", err)
	}
	_ = control.SetWriteDeadline(time.Time{})
	if err := control.SetReadDeadline(time.Now().Add(c.opts.AuthTimeout)); err != nil {
		closeConn()
		return nil, fmt.Errorf("set control read deadline: %w", err)
	}
	frame, err := protocol.ReadFrame(control, protocol.MaxFramePayload)
	_ = control.SetReadDeadline(time.Time{})
	if err != nil {
		closeConn()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, protocol.ErrBadVersion) || errors.Is(err, protocol.ErrReservedBits) || errors.Is(err, protocol.ErrFrameTooLarge) || errors.Is(err, protocol.ErrMalformedFrame) {
			return nil, permanent(fmt.Errorf("invalid authentication response from server: %w", err))
		}
		return nil, fmt.Errorf("read authentication response: %w", err)
	}

	switch frame.Type {
	case protocol.FrameError:
		code, derr := protocol.DecodeError(frame.Payload)
		closeConn()
		if derr != nil {
			return nil, permanent(errors.New("invalid authentication error response from server"))
		}
		return nil, permanent(fmt.Errorf("authentication rejected by server: %s", code))
	case protocol.FrameAuthOK:
		allowTCP, allowUDP, derr := protocol.DecodeAllowLists(frame.Payload)
		if derr != nil {
			closeConn()
			return nil, permanent(fmt.Errorf("invalid authentication response from server: %w", derr))
		}
		if err := c.checkAllowed(allowTCP, allowUDP); err != nil {
			closeConn()
			return nil, permanent(err)
		}
		return newClientTunnel(c, conn, control), nil
	default:
		closeConn()
		return nil, permanent(fmt.Errorf("unexpected authentication frame type %d from server", frame.Type))
	}
}

func (c *Client) checkAllowed(allowTCP, allowUDP []uint16) error {
	tcpSet := make(map[uint16]struct{}, len(allowTCP))
	for _, p := range allowTCP {
		tcpSet[p] = struct{}{}
	}
	udpSet := make(map[uint16]struct{}, len(allowUDP))
	for _, p := range allowUDP {
		udpSet[p] = struct{}{}
	}
	for _, m := range c.cfg.TCP {
		if _, ok := tcpSet[m.TargetPort]; !ok {
			return fmt.Errorf("server policy denies TCP mapping %d:%d", m.LocalPort, m.TargetPort)
		}
	}
	for _, m := range c.cfg.UDP {
		if _, ok := udpSet[m.TargetPort]; !ok {
			return fmt.Errorf("server policy denies UDP mapping %d:%d", m.LocalPort, m.TargetPort)
		}
	}
	return nil
}

func (c *Client) onUDPDrop(reason forward.DropReason, port uint16) {
	switch reason {
	case forward.DropOversize:
		c.stats.oversizeDrops.Add(1)
		if ok, suppressed := c.limiter.Allow("udp-oversize"); ok {
			c.logger.Printf("UDP datagram for local port %d exceeds tunnel datagram limit; dropped without truncation (suppressed %d similar messages)", port, suppressed)
		}
	case forward.DropMalformed:
		c.stats.malformedDrops.Add(1)
		if ok, suppressed := c.limiter.Allow("udp-malformed"); ok {
			c.logger.Printf("malformed UDP datagram from tunnel dropped (suppressed %d similar messages)", suppressed)
		}
	case forward.DropLimit:
		c.stats.limitDrops.Add(1)
		if ok, suppressed := c.limiter.Allow("udp-limit"); ok {
			c.logger.Printf("UDP session limit reached; datagram for local port %d dropped (suppressed %d similar messages)", port, suppressed)
		}
	case forward.DropUnknown:
		c.stats.unknownDrops.Add(1)
		if ok, suppressed := c.limiter.Allow("udp-unknown"); ok {
			c.logger.Printf("UDP response for unknown session dropped (suppressed %d similar messages)", suppressed)
		}
	default:
		c.stats.writeDrops.Add(1)
	}
}
