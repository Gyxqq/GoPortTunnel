package server

import (
	"context"
	"errors"
	"net"
	"strconv"
	"time"

	"goporttunnel/internal/forward"
	"goporttunnel/internal/protocol"
)

// rejectStream sends an Error frame, half-closes the stream write side, and
// stops reading. The peer is expected to close or reset its side after
// reading the error.
func (s *Server) rejectStream(stream forward.Stream, code protocol.ErrorCode) {
	_ = stream.SetWriteDeadline(time.Now().Add(authRejectGrace))
	if err := protocol.WriteError(stream, code); err == nil {
		_ = stream.SetWriteDeadline(time.Time{})
		_ = stream.CloseWrite()
	} else {
		_ = stream.SetWriteDeadline(time.Time{})
	}
	stream.CancelRead()
}

// serveTCPStream validates a TCPOpen request (reading it when first is nil),
// checks allow_tcp, dials the server's fixed 127.0.0.1 target, sends TCPOK,
// and relays bytes with half-close support.
func (s *Server) serveTCPStream(ctx context.Context, stream forward.Stream, remote, remoteIP string, first *protocol.Frame) {
	var frame protocol.Frame
	if first == nil {
		_ = stream.SetReadDeadline(time.Now().Add(tcpRequestTimeout))
		f, err := protocol.ReadFrame(stream, protocol.MaxStreamPayload)
		_ = stream.SetReadDeadline(time.Time{})
		if err != nil {
			code := protocol.ErrCodeMalformed
			if errors.Is(err, protocol.ErrBadVersion) {
				code = protocol.ErrCodeBadVersion
			}
			s.stats.malformedDrops.Add(1)
			if ok, suppressed := s.limiter.Allow("tcp-malformed:" + remoteIP); ok {
				s.logger.Printf("malformed TCP request from %s rejected (suppressed %d similar messages)", remote, suppressed)
			}
			s.rejectStream(stream, code)
			return
		}
		frame = f
	} else {
		frame = *first
	}
	if frame.Type != protocol.FrameTCPOpen {
		s.stats.malformedDrops.Add(1)
		if ok, suppressed := s.limiter.Allow("tcp-malformed:" + remoteIP); ok {
			s.logger.Printf("malformed TCP request from %s rejected (suppressed %d similar messages)", remote, suppressed)
		}
		s.rejectStream(stream, protocol.ErrCodeMalformed)
		return
	}
	port, err := protocol.DecodeTCPPort(frame.Payload)
	if err != nil {
		s.stats.malformedDrops.Add(1)
		s.rejectStream(stream, protocol.ErrCodeMalformed)
		return
	}
	if _, allowed := s.allowTCP[port]; !allowed {
		s.stats.forbiddenDrops.Add(1)
		if ok, suppressed := s.limiter.Allow("tcp-forbidden:" + remoteIP); ok {
			s.logger.Printf("TCP request from %s for disallowed port %d rejected (suppressed %d similar messages)", remote, port, suppressed)
		}
		s.rejectStream(stream, protocol.ErrCodeForbidden)
		return
	}

	dialCtx, cancel := context.WithTimeout(ctx, s.opts.DialTimeout)
	target, err := (&net.Dialer{}).DialContext(dialCtx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	cancel()
	if err != nil {
		s.stats.dialFailures.Add(1)
		if ok, suppressed := s.limiter.Allow("tcp-dial:" + remoteIP); ok {
			s.logger.Printf("TCP dial to 127.0.0.1:%d for %s failed: %v (suppressed %d similar messages)", port, remote, err, suppressed)
		}
		s.rejectStream(stream, protocol.ErrCodeDialFailed)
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

// dispatchUDP validates one tunnel datagram, checks allow_udp, and hands the
// payload to the tunnel's UDP session manager.
func (s *Server) dispatchUDP(raw []byte, remote, remoteIP string, udp *forward.ServerUDP) {
	port, sessionID, payload, err := protocol.DecodeDatagram(raw)
	if err != nil {
		s.stats.malformedDrops.Add(1)
		if ok, suppressed := s.limiter.Allow("udp-malformed:" + remoteIP); ok {
			s.logger.Printf("malformed UDP datagram from %s dropped (suppressed %d similar messages)", remote, suppressed)
		}
		return
	}
	if _, allowed := s.allowUDP[port]; !allowed {
		s.stats.forbiddenDrops.Add(1)
		if ok, suppressed := s.limiter.Allow("udp-forbidden:" + remoteIP); ok {
			s.logger.Printf("UDP datagram from %s to disallowed port %d dropped (suppressed %d similar messages)", remote, port, suppressed)
		}
		return
	}
	udp.Handle(port, sessionID, payload)
}

func (s *Server) onUDPDrop(remote, remoteIP string, reason forward.DropReason, port uint16) {
	switch reason {
	case forward.DropOversize:
		s.stats.oversizeDrops.Add(1)
		if ok, suppressed := s.limiter.Allow("udp-oversize:" + remoteIP); ok {
			s.logger.Printf("UDP datagram for port %d from %s exceeds tunnel datagram limit; dropped without truncation (suppressed %d similar messages)", port, remote, suppressed)
		}
	case forward.DropLimit:
		s.stats.limitDrops.Add(1)
		if ok, suppressed := s.limiter.Allow("udp-limit:" + remoteIP); ok {
			s.logger.Printf("UDP session limit reached for %s; packet dropped (suppressed %d similar messages)", remote, suppressed)
		}
	case forward.DropMalformed:
		s.stats.malformedDrops.Add(1)
	case forward.DropUnknown:
		s.stats.unknownDrops.Add(1)
	default:
		s.stats.writeDrops.Add(1)
		if ok, suppressed := s.limiter.Allow("udp-write:" + remoteIP); ok {
			s.logger.Printf("UDP forwarding error for port %d from %s (suppressed %d similar messages)", port, remote, suppressed)
		}
	}
}
