package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"goporttunnel/internal/auth"
	"goporttunnel/internal/forward"
	"goporttunnel/internal/protocol"
	"goporttunnel/internal/tcpmux"
)

// serverTCPTunnel implements one tunnel accepted by a listen_tcp endpoint.
// After the TLS 1.3 handshake and the same framed Auth/AuthOK exchange used by
// QUIC, all traffic runs over a tcpmux session: the first accepted stream
// carries control Ping/Pong frames, a dedicated stream carries framed UDP
// datagrams, and every TCP connection uses its own stream.
type serverTCPTunnel struct {
	srv      *Server
	raw      net.Conn
	tlsConn  *tls.Conn
	remote   string
	remoteIP string
	ctx      context.Context
	cancel   context.CancelFunc

	closeOnce sync.Once
	wg        sync.WaitGroup
	mux       *tcpmux.Session
	udp       *forward.ServerUDP

	streamMu       sync.Mutex
	controlStarted bool
	udpStarted     bool
	udpStream      forward.Stream
	udpWriteMu     sync.Mutex

	activeStreams atomic.Int64
}

func newServerTCPTunnel(srv *Server, raw net.Conn) *serverTCPTunnel {
	remote := raw.RemoteAddr().String()
	remoteIP := remote
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remoteIP = host
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &serverTCPTunnel{
		srv:      srv,
		raw:      raw,
		remote:   remote,
		remoteIP: remoteIP,
		ctx:      ctx,
		cancel:   cancel,
	}
}

func (t *serverTCPTunnel) shutdown() {
	t.abort()
}

// abort closes the connection and all tunnel resources without waiting for
// per-stream goroutines; run's deferred close waits for them.
func (t *serverTCPTunnel) abort() {
	t.closeOnce.Do(func() {
		t.cancel()
		_ = t.raw.Close()
		if t.tlsConn != nil {
			_ = t.tlsConn.Close()
		}
		if t.mux != nil {
			_ = t.mux.Close()
		}
		if t.udp != nil {
			t.udp.Close()
		}
	})
}

func (t *serverTCPTunnel) close() {
	t.abort()
	t.wg.Wait()
}

func (t *serverTCPTunnel) run() {
	defer t.close()

	tlsConn := tls.Server(t.raw, t.srv.tcpTLSConfig)
	t.tlsConn = tlsConn
	_ = tlsConn.SetDeadline(time.Now().Add(t.srv.opts.AuthTimeout))
	if err := tlsConn.Handshake(); err != nil {
		return
	}

	frame, err := protocol.ReadFrame(tlsConn, protocol.MaxFramePayload)
	if err != nil {
		code := protocol.ErrCodeMalformed
		if errors.Is(err, protocol.ErrBadVersion) {
			code = protocol.ErrCodeBadVersion
		}
		if errors.Is(err, protocol.ErrBadVersion) || errors.Is(err, protocol.ErrFrameTooLarge) || errors.Is(err, protocol.ErrReservedBits) {
			t.srv.stats.malformedDrops.Add(1)
		}
		t.logInvalidAuth()
		t.rejectAuth(code)
		return
	}
	if frame.Type != protocol.FrameAuth || len(frame.Payload) != auth.KeyLen {
		t.srv.stats.malformedDrops.Add(1)
		t.logInvalidAuth()
		t.rejectAuth(protocol.ErrCodeMalformed)
		return
	}
	if !t.srv.cfg.Key.Equal(frame.Payload) {
		t.srv.stats.authFailures.Add(1)
		if ok, suppressed := t.srv.limiter.Allow("auth-fail:" + t.remoteIP); ok {
			t.srv.logger.Printf("authentication failed from %s (suppressed %d similar messages)", t.remote, suppressed)
		}
		t.rejectAuth(protocol.ErrCodeAuthFailed)
		return
	}

	if err := tlsConn.SetWriteDeadline(time.Now().Add(frameWriteTimeout)); err != nil {
		return
	}
	err = protocol.WriteFrame(tlsConn, protocol.FrameAuthOK, t.srv.authOKPayload)
	if err != nil {
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	t.mux = tcpmux.NewServer(tlsConn, tcpmux.Config{
		MaxStreams:    t.srv.opts.MaxTCPStreams + 16,
		AcceptBacklog: 64,
	})
	t.udp = forward.NewServerUDP(t.sendDatagram, t.srv.opts.UDPIdleTimeout, t.srv.opts.MaxUDPSessions, func(reason forward.DropReason, port uint16) {
		t.srv.onUDPDrop(t.remote, t.remoteIP, reason, port)
	})

	for {
		st, err := t.mux.AcceptStream(t.ctx.Done())
		if err != nil {
			return
		}
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			t.handleStream(st)
		}()
	}
}

func (t *serverTCPTunnel) logInvalidAuth() {
	if ok, suppressed := t.srv.limiter.Allow("auth-invalid:" + t.remoteIP); ok {
		t.srv.logger.Printf("invalid authentication request from %s (suppressed %d similar messages)", t.remote, suppressed)
	}
}

// rejectAuth sends an error frame and gives the peer a short window to read
// it before closing the connection.
func (t *serverTCPTunnel) rejectAuth(code protocol.ErrorCode) {
	_ = t.tlsConn.SetWriteDeadline(time.Now().Add(authRejectGrace))
	_ = protocol.WriteError(t.tlsConn, code)
	_ = t.tlsConn.SetWriteDeadline(time.Time{})
	_ = t.tlsConn.SetReadDeadline(time.Now().Add(authRejectGrace))
	var b [1]byte
	_, _ = t.tlsConn.Read(b[:])
	_ = t.tlsConn.Close()
}

func (t *serverTCPTunnel) handleStream(st *tcpmux.Stream) {
	_ = st.SetReadDeadline(time.Now().Add(tcpRequestTimeout))
	frame, err := protocol.ReadFrame(st, protocol.MaxStreamPayload)
	_ = st.SetReadDeadline(time.Time{})
	if err != nil {
		code := protocol.ErrCodeMalformed
		if errors.Is(err, protocol.ErrBadVersion) {
			code = protocol.ErrCodeBadVersion
		}
		t.srv.stats.malformedDrops.Add(1)
		if ok, suppressed := t.srv.limiter.Allow("tcp-malformed:" + t.remoteIP); ok {
			t.srv.logger.Printf("malformed TCP request from %s rejected (suppressed %d similar messages)", t.remote, suppressed)
		}
		t.srv.rejectStream(st, code)
		return
	}

	switch frame.Type {
	case protocol.FrameTCPOpen:
		if !t.acquireStream() {
			t.srv.stats.limitDrops.Add(1)
			if ok, suppressed := t.srv.limiter.Allow("tcp-limit:" + t.remoteIP); ok {
				t.srv.logger.Printf("TCP stream limit reached for %s; rejecting request (suppressed %d similar messages)", t.remote, suppressed)
			}
			t.srv.rejectStream(st, protocol.ErrCodeLimitExceeded)
			return
		}
		defer t.activeStreams.Add(-1)
		t.srv.serveTCPStream(t.ctx, st, t.remote, t.remoteIP, &frame)

	case protocol.FramePing:
		if len(frame.Payload) != 0 {
			t.malformedStream(st)
			return
		}
		if !t.claimControl() {
			t.srv.rejectStream(st, protocol.ErrCodeUnsupported)
			return
		}
		t.controlLoop(st)

	case protocol.FrameUDPStream:
		if len(frame.Payload) != 0 {
			t.malformedStream(st)
			return
		}
		if !t.claimUDPStream(st) {
			t.srv.rejectStream(st, protocol.ErrCodeUnsupported)
			return
		}
		t.udpStreamLoop(st)

	default:
		t.malformedStream(st)
	}
}

func (t *serverTCPTunnel) malformedStream(st *tcpmux.Stream) {
	t.srv.stats.malformedDrops.Add(1)
	if ok, suppressed := t.srv.limiter.Allow("tcp-malformed:" + t.remoteIP); ok {
		t.srv.logger.Printf("malformed stream request from %s rejected (suppressed %d similar messages)", t.remote, suppressed)
	}
	t.srv.rejectStream(st, protocol.ErrCodeMalformed)
}

func (t *serverTCPTunnel) claimControl() bool {
	t.streamMu.Lock()
	defer t.streamMu.Unlock()
	if t.controlStarted {
		return false
	}
	t.controlStarted = true
	return true
}

func (t *serverTCPTunnel) claimUDPStream(st forward.Stream) bool {
	t.streamMu.Lock()
	defer t.streamMu.Unlock()
	if t.udpStarted {
		return false
	}
	t.udpStarted = true
	t.udpStream = st
	return true
}

func (t *serverTCPTunnel) acquireStream() bool {
	maxStreams := int64(t.srv.opts.MaxTCPStreams)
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

func (t *serverTCPTunnel) controlLoop(st forward.Stream) {
	for {
		_ = st.SetReadDeadline(time.Now().Add(maxIdleTimeout))
		frame, err := protocol.ReadFrame(st, protocol.MaxFramePayload)
		if err != nil {
			t.abort()
			return
		}
		if frame.Type != protocol.FramePing || len(frame.Payload) != 0 {
			t.srv.stats.malformedDrops.Add(1)
			if ok, suppressed := t.srv.limiter.Allow("control-invalid:" + t.remoteIP); ok {
				t.srv.logger.Printf("invalid control frame from %s; closing tunnel (suppressed %d similar messages)", t.remote, suppressed)
			}
			t.abort()
			return
		}
		_ = st.SetWriteDeadline(time.Now().Add(frameWriteTimeout))
		err = protocol.WriteFrame(st, protocol.FramePong, nil)
		_ = st.SetWriteDeadline(time.Time{})
		if err != nil {
			t.abort()
			return
		}
	}
}

func (t *serverTCPTunnel) udpStreamLoop(st forward.Stream) {
	for {
		frame, err := protocol.ReadFrame(st, protocol.MaxDatagramPayload)
		if err != nil {
			t.abort()
			return
		}
		if frame.Type != protocol.FrameDatagram {
			t.srv.stats.malformedDrops.Add(1)
			if ok, suppressed := t.srv.limiter.Allow("udp-malformed:" + t.remoteIP); ok {
				t.srv.logger.Printf("malformed UDP frame from %s dropped; closing tunnel (suppressed %d similar messages)", t.remote, suppressed)
			}
			t.abort()
			return
		}
		t.srv.dispatchUDP(frame.Payload, t.remote, t.remoteIP, t.udp)
	}
}

func (t *serverTCPTunnel) sendDatagram(datagram []byte) error {
	t.streamMu.Lock()
	st := t.udpStream
	t.streamMu.Unlock()
	if st == nil {
		return errors.New("UDP carrier stream is not established")
	}
	t.udpWriteMu.Lock()
	defer t.udpWriteMu.Unlock()
	return protocol.WriteFrameLimit(st, protocol.FrameDatagram, datagram, protocol.MaxDatagramPayload)
}
