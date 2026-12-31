package server

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"goporttunnel/internal/auth"
	"goporttunnel/internal/forward"
	"goporttunnel/internal/protocol"
)

const (
	appCodeAuthTimeout    quic.ApplicationErrorCode = 0x100
	appCodeProtocolError  quic.ApplicationErrorCode = 0x102
	appCodeServerShutdown quic.ApplicationErrorCode = 0x103
	appCodeNormalClose    quic.ApplicationErrorCode = 0

	rejectStreamCode quic.StreamErrorCode = 0x201
)

type serverTunnel struct {
	srv           *Server
	conn          *quic.Conn
	remote        string
	remoteIP      string
	closeOnce     sync.Once
	wg            sync.WaitGroup
	activeStreams atomic.Int64
	udp           *forward.ServerUDP
}

func newServerTunnel(srv *Server, conn *quic.Conn) *serverTunnel {
	remote := conn.RemoteAddr().String()
	remoteIP := remote
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remoteIP = host
	}
	return &serverTunnel{srv: srv, conn: conn, remote: remote, remoteIP: remoteIP}
}

func (t *serverTunnel) fail(code quic.ApplicationErrorCode, desc string) {
	t.closeOnce.Do(func() {
		_ = t.conn.CloseWithError(code, desc)
	})
}

func (t *serverTunnel) close() {
	t.fail(appCodeNormalClose, "")
	if t.udp != nil {
		t.udp.Close()
	}
	t.wg.Wait()
}

func (t *serverTunnel) run() {
	defer t.close()

	ctx := t.conn.Context()
	timer := time.AfterFunc(t.srv.opts.AuthTimeout, func() {
		t.fail(appCodeAuthTimeout, "authentication timeout")
	})

	control, err := t.conn.AcceptStream(ctx)
	if err != nil {
		timer.Stop()
		return
	}
	frame, err := protocol.ReadFrame(control, protocol.MaxFramePayload)
	timer.Stop()
	if err != nil {
		code := protocol.ErrCodeMalformed
		if errors.Is(err, protocol.ErrBadVersion) {
			code = protocol.ErrCodeBadVersion
		}
		if errors.Is(err, protocol.ErrBadVersion) || errors.Is(err, protocol.ErrFrameTooLarge) || errors.Is(err, protocol.ErrReservedBits) {
			t.srv.stats.malformedDrops.Add(1)
		}
		t.logInvalidAuth()
		t.rejectAuth(control, code)
		return
	}
	if frame.Type != protocol.FrameAuth || len(frame.Payload) != auth.KeyLen {
		t.srv.stats.malformedDrops.Add(1)
		t.logInvalidAuth()
		t.rejectAuth(control, protocol.ErrCodeMalformed)
		return
	}
	if !t.srv.cfg.Key.Equal(frame.Payload) {
		t.srv.stats.authFailures.Add(1)
		if ok, suppressed := t.srv.limiter.Allow("auth-fail:" + t.remoteIP); ok {
			t.srv.logger.Printf("authentication failed from %s (suppressed %d similar messages)", t.remote, suppressed)
		}
		t.rejectAuth(control, protocol.ErrCodeAuthFailed)
		return
	}

	if err := control.SetWriteDeadline(time.Now().Add(frameWriteTimeout)); err != nil {
		t.fail(appCodeProtocolError, "control stream closed")
		return
	}
	err = protocol.WriteFrame(control, protocol.FrameAuthOK, t.srv.authOKPayload)
	_ = control.SetWriteDeadline(time.Time{})
	if err != nil {
		return
	}

	t.udp = forward.NewServerUDP(t.sendDatagram, t.srv.opts.UDPIdleTimeout, t.srv.opts.MaxUDPSessions, t.onUDPDrop)
	t.wg.Add(2)
	go t.controlLoop(control)
	go t.udpReceiveLoop()

	for {
		stream, err := t.conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		if !t.acquireStream() {
			t.srv.stats.limitDrops.Add(1)
			if ok, suppressed := t.srv.limiter.Allow("tcp-limit:" + t.remoteIP); ok {
				t.srv.logger.Printf("TCP stream limit reached for %s; rejecting request (suppressed %d similar messages)", t.remote, suppressed)
			}
			t.rejectStream(stream, protocol.ErrCodeLimitExceeded)
			continue
		}
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			defer t.activeStreams.Add(-1)
			t.handleTCPStream(stream)
		}()
	}
}

func (t *serverTunnel) logInvalidAuth() {
	if ok, suppressed := t.srv.limiter.Allow("auth-invalid:" + t.remoteIP); ok {
		t.srv.logger.Printf("invalid authentication request from %s (suppressed %d similar messages)", t.remote, suppressed)
	}
}

// rejectAuth sends an error frame and gives the peer a short window to read it
// and close the connection before the tunnel is torn down.
func (t *serverTunnel) rejectAuth(stream *quic.Stream, code protocol.ErrorCode) {
	_ = stream.SetWriteDeadline(time.Now().Add(authRejectGrace))
	_ = protocol.WriteError(stream, code)
	_ = stream.Close()
	_ = stream.SetWriteDeadline(time.Time{})
	_ = stream.SetReadDeadline(time.Now().Add(authRejectGrace))
	var b [1]byte
	_, _ = stream.Read(b[:])
	_ = stream.SetReadDeadline(time.Time{})
	stream.CancelRead(rejectStreamCode)
}

func (t *serverTunnel) rejectStream(stream *quic.Stream, code protocol.ErrorCode) {
	_ = stream.SetWriteDeadline(time.Now().Add(authRejectGrace))
	_ = protocol.WriteError(stream, code)
	_ = stream.Close()
	_ = stream.SetWriteDeadline(time.Time{})
	stream.CancelRead(rejectStreamCode)
}

func (t *serverTunnel) acquireStream() bool {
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

func (t *serverTunnel) handleTCPStream(stream *quic.Stream) {
	_ = stream.SetReadDeadline(time.Now().Add(tcpRequestTimeout))
	frame, err := protocol.ReadFrame(stream, protocol.MaxStreamPayload)
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		code := protocol.ErrCodeMalformed
		if errors.Is(err, protocol.ErrBadVersion) {
			code = protocol.ErrCodeBadVersion
		}
		t.srv.stats.malformedDrops.Add(1)
		if ok, suppressed := t.srv.limiter.Allow("tcp-malformed:" + t.remoteIP); ok {
			t.srv.logger.Printf("malformed TCP request from %s rejected (suppressed %d similar messages)", t.remote, suppressed)
		}
		t.rejectStream(stream, code)
		return
	}
	if frame.Type != protocol.FrameTCPOpen {
		t.srv.stats.malformedDrops.Add(1)
		if ok, suppressed := t.srv.limiter.Allow("tcp-malformed:" + t.remoteIP); ok {
			t.srv.logger.Printf("malformed TCP request from %s rejected (suppressed %d similar messages)", t.remote, suppressed)
		}
		t.rejectStream(stream, protocol.ErrCodeMalformed)
		return
	}
	port, err := protocol.DecodeTCPPort(frame.Payload)
	if err != nil {
		t.srv.stats.malformedDrops.Add(1)
		t.rejectStream(stream, protocol.ErrCodeMalformed)
		return
	}
	if _, allowed := t.srv.allowTCP[port]; !allowed {
		t.srv.stats.forbiddenDrops.Add(1)
		if ok, suppressed := t.srv.limiter.Allow("tcp-forbidden:" + t.remoteIP); ok {
			t.srv.logger.Printf("TCP request from %s for disallowed port %d rejected (suppressed %d similar messages)", t.remote, port, suppressed)
		}
		t.rejectStream(stream, protocol.ErrCodeForbidden)
		return
	}

	dialCtx, cancel := context.WithTimeout(t.conn.Context(), t.srv.opts.DialTimeout)
	target, err := (&net.Dialer{}).DialContext(dialCtx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	cancel()
	if err != nil {
		t.srv.stats.dialFailures.Add(1)
		if ok, suppressed := t.srv.limiter.Allow("tcp-dial:" + t.remoteIP); ok {
			t.srv.logger.Printf("TCP dial to 127.0.0.1:%d for %s failed: %v (suppressed %d similar messages)", port, t.remote, err, suppressed)
		}
		t.rejectStream(stream, protocol.ErrCodeDialFailed)
		return
	}

	if err := stream.SetWriteDeadline(time.Now().Add(frameWriteTimeout)); err != nil {
		_ = target.Close()
		return
	}
	err = protocol.WriteFrame(stream, protocol.FrameTCPOK, nil)
	_ = stream.SetWriteDeadline(time.Time{})
	if err != nil {
		_ = target.Close()
		return
	}
	forward.Relay(stream, target)
}

func (t *serverTunnel) controlLoop(stream *quic.Stream) {
	defer t.wg.Done()
	for {
		frame, err := protocol.ReadFrame(stream, protocol.MaxFramePayload)
		if err != nil {
			t.fail(appCodeProtocolError, "control stream closed")
			return
		}
		if frame.Type != protocol.FramePing || len(frame.Payload) != 0 {
			t.srv.stats.malformedDrops.Add(1)
			if ok, suppressed := t.srv.limiter.Allow("control-invalid:" + t.remoteIP); ok {
				t.srv.logger.Printf("invalid control frame from %s; closing tunnel (suppressed %d similar messages)", t.remote, suppressed)
			}
			t.fail(appCodeProtocolError, "invalid control frame")
			return
		}
		_ = stream.SetWriteDeadline(time.Now().Add(frameWriteTimeout))
		err = protocol.WriteFrame(stream, protocol.FramePong, nil)
		_ = stream.SetWriteDeadline(time.Time{})
		if err != nil {
			t.fail(appCodeProtocolError, "write pong")
			return
		}
	}
}

func (t *serverTunnel) sendDatagram(datagram []byte) error {
	return t.conn.SendDatagram(datagram)
}

func (t *serverTunnel) udpReceiveLoop() {
	defer t.wg.Done()
	ctx := t.conn.Context()
	for {
		raw, err := t.conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		port, sessionID, payload, err := protocol.DecodeDatagram(raw)
		if err != nil {
			t.srv.stats.malformedDrops.Add(1)
			if ok, suppressed := t.srv.limiter.Allow("udp-malformed:" + t.remoteIP); ok {
				t.srv.logger.Printf("malformed UDP datagram from %s dropped (suppressed %d similar messages)", t.remote, suppressed)
			}
			continue
		}
		if _, allowed := t.srv.allowUDP[port]; !allowed {
			t.srv.stats.forbiddenDrops.Add(1)
			if ok, suppressed := t.srv.limiter.Allow("udp-forbidden:" + t.remoteIP); ok {
				t.srv.logger.Printf("UDP datagram from %s to disallowed port %d dropped (suppressed %d similar messages)", t.remote, port, suppressed)
			}
			continue
		}
		t.udp.Handle(port, sessionID, payload)
	}
}

func (t *serverTunnel) onUDPDrop(reason forward.DropReason, port uint16) {
	switch reason {
	case forward.DropOversize:
		t.srv.stats.oversizeDrops.Add(1)
		if ok, suppressed := t.srv.limiter.Allow("udp-oversize:" + t.remoteIP); ok {
			t.srv.logger.Printf("UDP datagram for port %d from %s exceeds QUIC datagram limit; dropped without truncation (suppressed %d similar messages)", port, t.remote, suppressed)
		}
	case forward.DropLimit:
		t.srv.stats.limitDrops.Add(1)
		if ok, suppressed := t.srv.limiter.Allow("udp-limit:" + t.remoteIP); ok {
			t.srv.logger.Printf("UDP session limit reached for %s; packet dropped (suppressed %d similar messages)", t.remote, suppressed)
		}
	case forward.DropMalformed:
		t.srv.stats.malformedDrops.Add(1)
	case forward.DropUnknown:
		t.srv.stats.unknownDrops.Add(1)
	default:
		t.srv.stats.writeDrops.Add(1)
		if ok, suppressed := t.srv.limiter.Allow("udp-write:" + t.remoteIP); ok {
			t.srv.logger.Printf("UDP forwarding error for port %d from %s (suppressed %d similar messages)", port, t.remote, suppressed)
		}
	}
}
