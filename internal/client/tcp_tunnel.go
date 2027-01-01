package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"goporttunnel/internal/auth"
	"goporttunnel/internal/forward"
	"goporttunnel/internal/protocol"
	"goporttunnel/internal/tcpmux"
)

// connectTCP dials a server listen_tcp endpoint, performs the TLS 1.3
// handshake with certificate pinning, authenticates with the same framed
// Auth/AuthOK exchange as QUIC, and returns a tcpmux-backed tunnel.
func (c *Client) connectTCP(ctx context.Context) (tunnel, error) {
	tlsCfg, verifyFailure := auth.ClientTCPTLSConfig(c.cfg.ServerPin)
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: handshakeIdleTimeout, KeepAlive: keepAlivePeriod},
		Config:    tlsCfg,
	}
	dialCtx, cancel := context.WithTimeout(ctx, handshakeIdleTimeout)
	rawConn, err := dialer.DialContext(dialCtx, "tcp", c.cfg.Server)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if verr := verifyFailure(); verr != nil {
			return nil, permanent(fmt.Errorf("server certificate verification failed: %w", verr))
		}
		return nil, fmt.Errorf("connect to %s: %w", c.cfg.Server, err)
	}
	tlsConn, ok := rawConn.(*tls.Conn)
	if !ok {
		_ = rawConn.Close()
		return nil, errors.New("TCP dial did not return a TLS connection")
	}
	closeConn := func() {
		_ = tlsConn.Close()
	}

	if err := tlsConn.SetDeadline(time.Now().Add(c.opts.AuthTimeout)); err != nil {
		closeConn()
		return nil, fmt.Errorf("set authentication deadline: %w", err)
	}
	if err := protocol.WriteFrame(tlsConn, protocol.FrameAuth, c.cfg.Key[:]); err != nil {
		closeConn()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("send authentication request: %w", err)
	}
	frame, err := protocol.ReadFrame(tlsConn, protocol.MaxFramePayload)
	_ = tlsConn.SetDeadline(time.Time{})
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
	default:
		closeConn()
		return nil, permanent(fmt.Errorf("unexpected authentication frame type %d from server", frame.Type))
	}

	mux := tcpmux.NewClient(tlsConn, tcpmux.Config{
		MaxStreams:    c.opts.MaxTCPStreams + 16,
		AcceptBacklog: 64,
	})
	control, err := mux.OpenStream()
	if err != nil {
		_ = mux.Close()
		return nil, fmt.Errorf("open control stream: %w", err)
	}
	var udpStream forward.Stream
	if len(c.cfg.UDP) > 0 {
		us, err := mux.OpenStream()
		if err != nil {
			_ = mux.Close()
			return nil, fmt.Errorf("open UDP carrier stream: %w", err)
		}
		if err := us.SetWriteDeadline(time.Now().Add(frameWriteTimeout)); err != nil {
			_ = mux.Close()
			return nil, fmt.Errorf("set UDP carrier write deadline: %w", err)
		}
		if err := protocol.WriteFrame(us, protocol.FrameUDPStream, nil); err != nil {
			_ = mux.Close()
			return nil, fmt.Errorf("open UDP carrier stream: %w", err)
		}
		_ = us.SetWriteDeadline(time.Time{})
		udpStream = us
	}
	return newClientTCPTunnel(c, tlsConn, mux, control, udpStream), nil
}

type clientTCPTunnel struct {
	client    *Client
	conn      *tls.Conn
	mux       *tcpmux.Session
	control   forward.Stream
	udpStream forward.Stream
	udp       *forward.ClientUDP

	udpWriteMu sync.Mutex

	done          chan struct{}
	closeOnce     sync.Once
	mu            sync.Mutex
	closed        bool
	failureErr    error
	wg            sync.WaitGroup
	activeStreams atomic.Int64
}

func newClientTCPTunnel(c *Client, conn *tls.Conn, mux *tcpmux.Session, control, udpStream forward.Stream) *clientTCPTunnel {
	t := &clientTCPTunnel{
		client:    c,
		conn:      conn,
		mux:       mux,
		control:   control,
		udpStream: udpStream,
		done:      make(chan struct{}),
	}
	t.udp = forward.NewClientUDP(
		t.sendDatagram,
		c.opts.UDPIdleTimeout,
		c.opts.MaxUDPSessions,
		c.onUDPDrop,
	)
	t.wg.Add(2)
	go t.pingLoop()
	go t.controlReader()
	if udpStream != nil {
		t.wg.Add(1)
		go t.udpReceiveLoop()
	}
	return t
}

func (t *clientTCPTunnel) doneCh() <-chan struct{} { return t.done }

func (t *clientTCPTunnel) fail(err error) {
	t.closeOnce.Do(func() {
		if err == nil {
			err = errors.New("tunnel closed")
		}
		t.mu.Lock()
		t.closed = true
		t.failureErr = err
		t.mu.Unlock()
		close(t.done)
		_ = t.mux.Close()
		_ = t.conn.Close()
		t.udp.Close()
	})
}

func (t *clientTCPTunnel) failure() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.failureErr != nil {
		return t.failureErr
	}
	return errors.New("tunnel closed")
}

func (t *clientTCPTunnel) shutdown() {
	t.fail(nil)
	t.wg.Wait()
}

func (t *clientTCPTunnel) addHandler() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	t.wg.Add(1)
	return true
}

func (t *clientTCPTunnel) acquireStream() bool {
	maxStreams := int64(t.client.opts.MaxTCPStreams)
	for {
		cur := t.activeStreams.Load()
		if cur >= maxStreams {
			return false
		}
		if t.activeStreams.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (t *clientTCPTunnel) pingLoop() {
	defer t.wg.Done()
	ticker := time.NewTicker(pingInterval)
	defer ticker.Stop()
	for {
		_ = t.control.SetWriteDeadline(time.Now().Add(frameWriteTimeout))
		err := protocol.WriteFrame(t.control, protocol.FramePing, nil)
		_ = t.control.SetWriteDeadline(time.Time{})
		if err != nil {
			t.fail(fmt.Errorf("write control ping: %w", err))
			return
		}
		select {
		case <-t.done:
			return
		case <-t.mux.Done():
			t.fail(fmt.Errorf("TCP tunnel closed: %w", t.mux.Err()))
			return
		case <-ticker.C:
		}
	}
}

func (t *clientTCPTunnel) controlReader() {
	defer t.wg.Done()
	for {
		_ = t.control.SetReadDeadline(time.Now().Add(controlReadTimeout))
		frame, err := protocol.ReadFrame(t.control, protocol.MaxFramePayload)
		if err != nil {
			t.fail(fmt.Errorf("control stream error: %w", err))
			return
		}
		if frame.Type != protocol.FramePong || len(frame.Payload) != 0 {
			t.fail(fmt.Errorf("unexpected control frame type %d", frame.Type))
			return
		}
	}
}

func (t *clientTCPTunnel) udpReceiveLoop() {
	defer t.wg.Done()
	for {
		frame, err := protocol.ReadFrame(t.udpStream, protocol.MaxDatagramPayload)
		if err != nil {
			t.fail(fmt.Errorf("UDP carrier stream error: %w", err))
			return
		}
		if frame.Type != protocol.FrameDatagram {
			t.fail(fmt.Errorf("unexpected UDP carrier frame type %d", frame.Type))
			return
		}
		t.udp.HandleResponse(frame.Payload)
	}
}

func (t *clientTCPTunnel) sendDatagram(datagram []byte) error {
	if t.udpStream == nil {
		return errors.New("UDP carrier stream is not established")
	}
	t.udpWriteMu.Lock()
	defer t.udpWriteMu.Unlock()
	return protocol.WriteFrameLimit(t.udpStream, protocol.FrameDatagram, datagram, protocol.MaxDatagramPayload)
}

func (t *clientTCPTunnel) forwardUDP(localPort, targetPort uint16, conn *net.UDPConn, src netip.AddrPort, datagram []byte) error {
	return t.udp.Forward(localPort, targetPort, conn, src, datagram)
}

func (t *clientTCPTunnel) openStream() (forward.Stream, error) {
	st, err := t.mux.OpenStream()
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (t *clientTCPTunnel) startLocalTCP(conn *net.TCPConn, targetPort uint16) {
	if !t.addHandler() {
		_ = conn.Close()
		return
	}
	go func() {
		defer t.wg.Done()
		if !t.acquireStream() {
			t.client.stats.limitDrops.Add(1)
			if ok, suppressed := t.client.limiter.Allow("tcp-limit"); ok {
				t.client.logger.Printf("TCP stream limit reached; local connection to port %d closed (suppressed %d similar messages)", targetPort, suppressed)
			}
			_ = conn.Close()
			return
		}
		defer t.activeStreams.Add(-1)
		t.client.relayLocalTCP(t.openStream, conn, targetPort)
	}()
}
