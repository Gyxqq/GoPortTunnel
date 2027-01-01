package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"goporttunnel/internal/forward"
	"goporttunnel/internal/protocol"
)

const (
	appCodeClientAbort  quic.ApplicationErrorCode = 0x200
	appCodeClientClosed quic.ApplicationErrorCode = 0x202
	localStreamCode     quic.StreamErrorCode      = 0x300
)

type clientTunnel struct {
	client        *Client
	conn          *quic.Conn
	control       forward.Stream
	udp           *forward.ClientUDP
	done          chan struct{}
	closeOnce     sync.Once
	mu            sync.Mutex
	closed        bool
	failureErr    error
	wg            sync.WaitGroup
	activeStreams atomic.Int64
}

func newClientTunnel(c *Client, conn *quic.Conn, control *quic.Stream) *clientTunnel {
	t := &clientTunnel{
		client:  c,
		conn:    conn,
		control: forward.QUICStream{Stream: control, Code: localStreamCode},
		done:    make(chan struct{}),
	}
	t.udp = forward.NewClientUDP(
		func(datagram []byte) error { return conn.SendDatagram(datagram) },
		c.opts.UDPIdleTimeout,
		c.opts.MaxUDPSessions,
		c.onUDPDrop,
	)
	t.wg.Add(3)
	go t.pingLoop()
	go t.controlReader()
	go t.udpReceiveLoop()
	return t
}

func (t *clientTunnel) doneCh() <-chan struct{} { return t.done }

func (t *clientTunnel) fail(err error) {
	t.closeOnce.Do(func() {
		if err == nil {
			err = errors.New("tunnel closed")
		}
		t.mu.Lock()
		t.closed = true
		t.failureErr = err
		t.mu.Unlock()
		close(t.done)
		_ = t.conn.CloseWithError(appCodeClientClosed, "tunnel closed")
		t.udp.Close()
	})
}

func (t *clientTunnel) failure() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.failureErr != nil {
		return t.failureErr
	}
	return errors.New("tunnel closed")
}

func (t *clientTunnel) shutdown() {
	t.fail(nil)
	t.wg.Wait()
}

func (t *clientTunnel) addHandler() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	t.wg.Add(1)
	return true
}

func (t *clientTunnel) acquireStream() bool {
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

func (t *clientTunnel) pingLoop() {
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
		case <-t.conn.Context().Done():
			t.fail(errors.New("QUIC connection closed"))
			return
		case <-ticker.C:
		}
	}
}

func (t *clientTunnel) controlReader() {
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

func (t *clientTunnel) udpReceiveLoop() {
	defer t.wg.Done()
	ctx := t.conn.Context()
	for {
		raw, err := t.conn.ReceiveDatagram(ctx)
		if err != nil {
			t.fail(fmt.Errorf("receive tunnel datagram: %w", err))
			return
		}
		t.udp.HandleResponse(raw)
	}
}

func (t *clientTunnel) forwardUDP(localPort, targetPort uint16, conn *net.UDPConn, src netip.AddrPort, datagram []byte) error {
	return t.udp.Forward(localPort, targetPort, conn, src, datagram)
}

func (t *clientTunnel) openStream() (forward.Stream, error) {
	openCtx, cancel := context.WithTimeout(t.conn.Context(), streamOpenTimeout)
	stream, err := t.conn.OpenStreamSync(openCtx)
	cancel()
	if err != nil {
		return nil, err
	}
	return forward.QUICStream{Stream: stream, Code: localStreamCode}, nil
}

func (t *clientTunnel) startLocalTCP(conn *net.TCPConn, targetPort uint16) {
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

// relayLocalTCP opens one tunnel stream, performs the TCPOpen/TCPOK handshake,
// and relays between the stream and the accepted local TCP connection.
func (c *Client) relayLocalTCP(open func() (forward.Stream, error), local *net.TCPConn, targetPort uint16) {
	defer local.Close()

	stream, err := open()
	if err != nil {
		return
	}
	req := protocol.EncodeTCPPort(targetPort)
	if err := stream.SetWriteDeadline(time.Now().Add(tcpHandshakeTimeout)); err != nil {
		stream.Abort()
		return
	}
	if err := protocol.WriteFrame(stream, protocol.FrameTCPOpen, req); err != nil {
		stream.Abort()
		return
	}
	_ = stream.SetWriteDeadline(time.Time{})
	if err := stream.SetReadDeadline(time.Now().Add(tcpHandshakeTimeout)); err != nil {
		stream.Abort()
		return
	}
	frame, err := protocol.ReadFrame(stream, protocol.MaxStreamPayload)
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		stream.Abort()
		return
	}
	if frame.Type != protocol.FrameTCPOK || len(frame.Payload) != 0 {
		if frame.Type == protocol.FrameError {
			if code, derr := protocol.DecodeError(frame.Payload); derr == nil && code != protocol.ErrCodeForbidden {
				if ok, suppressed := c.limiter.Allow("tcp-open-error"); ok {
					c.logger.Printf("server rejected TCP request for target port %d: %s (suppressed %d similar messages)", targetPort, code, suppressed)
				}
			}
		}
		stream.Abort()
		return
	}
	forward.Relay(stream, local)
}

// listenerSet holds the bound local TCP and UDP listeners and their loops.
type listenerSet struct {
	client  *Client
	tcp     []*tcpListener
	udp     []*udpListener
	wg      sync.WaitGroup
	started bool
}

type tcpListener struct {
	ln         *net.TCPListener
	localPort  uint16
	targetPort uint16
}

type udpListener struct {
	conn       *net.UDPConn
	localPort  uint16
	targetPort uint16
}

func (c *Client) bindListeners() (*listenerSet, error) {
	ls := &listenerSet{client: c}
	closeAll := func() {
		for _, l := range ls.tcp {
			_ = l.ln.Close()
		}
		for _, l := range ls.udp {
			_ = l.conn.Close()
		}
	}
	for _, bind := range c.cfg.Bind {
		ip := net.ParseIP(bind)
		if ip == nil {
			closeAll()
			return nil, fmt.Errorf("invalid bind IP %q", bind)
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		network := "tcp6"
		udpNetwork := "udp6"
		if ip.To4() != nil {
			network = "tcp4"
			udpNetwork = "udp4"
		}
		for _, m := range c.cfg.TCP {
			addr := &net.TCPAddr{IP: ip, Port: int(m.LocalPort)}
			ln, err := net.ListenTCP(network, addr)
			if err != nil {
				closeAll()
				return nil, fmt.Errorf("bind TCP listener %s for mapping %d:%d: %w", addr, m.LocalPort, m.TargetPort, err)
			}
			ls.tcp = append(ls.tcp, &tcpListener{ln: ln, localPort: m.LocalPort, targetPort: m.TargetPort})
		}
		for _, m := range c.cfg.UDP {
			addr := &net.UDPAddr{IP: ip, Port: int(m.LocalPort)}
			conn, err := net.ListenUDP(udpNetwork, addr)
			if err != nil {
				closeAll()
				return nil, fmt.Errorf("bind UDP listener %s for mapping %d:%d: %w", addr, m.LocalPort, m.TargetPort, err)
			}
			ls.udp = append(ls.udp, &udpListener{conn: conn, localPort: m.LocalPort, targetPort: m.TargetPort})
		}
	}
	return ls, nil
}

func (c *Client) startListeners(ctx context.Context, ls *listenerSet) {
	ls.started = true
	for _, l := range ls.tcp {
		ls.wg.Add(1)
		go func() {
			defer ls.wg.Done()
			c.acceptTCPLoop(ctx, l)
		}()
	}
	for _, l := range ls.udp {
		ls.wg.Add(1)
		go func() {
			defer ls.wg.Done()
			c.udpReadLoop(ctx, l)
		}()
	}
}

func (ls *listenerSet) stop() {
	for _, l := range ls.tcp {
		_ = l.ln.Close()
	}
	for _, l := range ls.udp {
		_ = l.conn.Close()
	}
	if ls.started {
		ls.wg.Wait()
	}
}

func (c *Client) acceptTCPLoop(ctx context.Context, l *tcpListener) {
	for {
		conn, err := l.ln.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			return
		}
		t := c.getCurrent()
		if t == nil {
			_ = conn.Close()
			continue
		}
		t.startLocalTCP(conn, l.targetPort)
	}
}

func (c *Client) udpReadLoop(ctx context.Context, l *udpListener) {
	buf := make([]byte, protocol.DatagramHeaderLen+protocol.MaxUDPPayload)
	payload := buf[protocol.DatagramHeaderLen:]
	for {
		n, src, err := l.conn.ReadFromUDPAddrPort(payload)
		if err != nil {
			return
		}
		t := c.getCurrent()
		if t == nil {
			continue
		}
		if err := t.forwardUDP(l.localPort, l.targetPort, l.conn, src, buf[:protocol.DatagramHeaderLen+n]); err != nil {
			// Non-oversize send errors indicate the tunnel connection is no
			// longer usable; its control reader will tear it down.
			if ok, suppressed := c.limiter.Allow("udp-send"); ok {
				c.logger.Printf("UDP send over tunnel failed for local port %d: %v (suppressed %d similar messages)", l.localPort, err, suppressed)
			}
		}
	}
}
