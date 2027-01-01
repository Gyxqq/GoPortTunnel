package integration

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"goporttunnel/internal/client"
	"goporttunnel/internal/config"
	"goporttunnel/internal/protocol"
	"goporttunnel/internal/server"
)

func TestWrongKeyExitsAndTargetUntouched(t *testing.T) {
	id := newTestIdentity(t)
	goodKey := testKey(0x41)
	wrongKey := testKey(0x42)
	echo := startTCPEcho(t)
	si := startServerAt(t, id, "127.0.0.1:0", goodKey, []uint16{echo.port}, nil, server.Options{})
	localTCP := freeTCPPort(t)
	cfg := config.ClientConfig{
		Server:    si.addr,
		Key:       wrongKey,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		TCP:       []config.Mapping{{LocalPort: localTCP, TargetPort: echo.port}},
	}
	ci := startClient(t, cfg, client.Options{})
	err := ci.waitDone(t, 4*time.Second)
	if err == nil {
		t.Fatal("client with wrong key exited without error")
	}
	if !client.IsPermanent(err) {
		t.Fatalf("wrong key error is not permanent: %v", err)
	}
	if !strings.Contains(err.Error(), "authentication") {
		t.Fatalf("wrong key error = %v, want explicit authentication failure", err)
	}
	deadline := time.Now().Add(time.Second)
	for si.srv.Stats().AuthFailures < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if si.srv.Stats().AuthFailures < 1 {
		t.Fatalf("AuthFailures = %d, want >= 1", si.srv.Stats().AuthFailures)
	}
	time.Sleep(100 * time.Millisecond)
	if echo.accepts.Load() != 0 {
		t.Fatalf("target accepted %d connections from wrong-key client, want 0", echo.accepts.Load())
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(localTCP)})
	if err != nil {
		t.Fatalf("client bound local listener despite failed authentication: %v", err)
	}
	_ = ln.Close()
}

func TestWrongPinExitsAndTargetUntouched(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x43)
	wrongPin := id.pin
	wrongPin[0] ^= 0xFF
	echo := startTCPEcho(t)
	si := startServerAt(t, id, "127.0.0.1:0", key, []uint16{echo.port}, nil, server.Options{})
	localTCP := freeTCPPort(t)
	cfg := config.ClientConfig{
		Server:    si.addr,
		Key:       key,
		ServerPin: wrongPin,
		Bind:      []string{"127.0.0.1"},
		TCP:       []config.Mapping{{LocalPort: localTCP, TargetPort: echo.port}},
	}
	ci := startClient(t, cfg, client.Options{})
	err := ci.waitDone(t, 6*time.Second)
	if err == nil {
		t.Fatal("client with wrong pin exited without error")
	}
	if !client.IsPermanent(err) {
		t.Fatalf("wrong pin error is not permanent: %v", err)
	}
	if !strings.Contains(err.Error(), "certificate verification failed") || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("wrong pin error = %v, want certificate fingerprint error", err)
	}
	time.Sleep(100 * time.Millisecond)
	if echo.accepts.Load() != 0 {
		t.Fatalf("target accepted %d connections from wrong-pin client, want 0", echo.accepts.Load())
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(localTCP)})
	if err != nil {
		t.Fatalf("client bound local listener despite pin failure: %v", err)
	}
	_ = ln.Close()
}

func TestClientWhitelistRejectedBeforeListeners(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x44)
	tcpEcho := startTCPEcho(t)
	udpEcho := startUDPEcho(t)
	// Both allow lists are empty: deny all.
	si := startServerAt(t, id, "127.0.0.1:0", key, nil, nil, server.Options{})

	cases := []struct {
		name    string
		makeCfg func(localTCP, localUDP uint16) config.ClientConfig
		wantSub string
		local   uint16
	}{
		{
			name: "tcp mapping denied",
			makeCfg: func(localTCP, _ uint16) config.ClientConfig {
				return config.ClientConfig{
					Server: si.addr, Key: key, ServerPin: id.pin, Bind: []string{"127.0.0.1"},
					TCP: []config.Mapping{{LocalPort: localTCP, TargetPort: tcpEcho.port}},
				}
			},
			wantSub: "denies TCP mapping",
			local:   freeTCPPort(t),
		},
		{
			name: "udp mapping denied",
			makeCfg: func(_, localUDP uint16) config.ClientConfig {
				return config.ClientConfig{
					Server: si.addr, Key: key, ServerPin: id.pin, Bind: []string{"127.0.0.1"},
					UDP: []config.Mapping{{LocalPort: localUDP, TargetPort: udpEcho.port}},
				}
			},
			wantSub: "denies UDP mapping",
			local:   freeUDPPort(t),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.makeCfg(tc.local, tc.local)
			ci := startClient(t, cfg, client.Options{})
			err := ci.waitDone(t, 3*time.Second)
			if err == nil || !client.IsPermanent(err) || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error = %v, want permanent substring %q", err, tc.wantSub)
			}
			if strings.HasPrefix(tc.name, "tcp") {
				ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(tc.local)})
				if err != nil {
					t.Fatalf("local TCP listener was opened despite whitelist rejection: %v", err)
				}
				_ = ln.Close()
			} else {
				conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(tc.local)})
				if err != nil {
					t.Fatalf("local UDP listener was opened despite whitelist rejection: %v", err)
				}
				_ = conn.Close()
			}
		})
	}
	if tcpEcho.accepts.Load() != 0 || udpEcho.count.Load() != 0 {
		t.Fatalf("targets were contacted despite whitelist rejection: tcp=%d udp=%d", tcpEcho.accepts.Load(), udpEcho.count.Load())
	}
}

func writeStreamAll(t *testing.T, stream *quic.Stream, data []byte) {
	t.Helper()
	for len(data) > 0 {
		n, err := stream.Write(data)
		if err != nil {
			t.Fatalf("write stream: %v", err)
		}
		data = data[n:]
	}
}

func manualFrameHeader(version, typ byte, reserved uint16, length uint32) []byte {
	hdr := make([]byte, protocol.FrameHeaderLen)
	hdr[0] = version
	hdr[1] = typ
	binary.BigEndian.PutUint16(hdr[2:4], reserved)
	binary.BigEndian.PutUint32(hdr[4:8], length)
	return hdr
}

func TestUnauthenticatedRequestsFailClosed(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x45)
	echo := startTCPEcho(t)
	si := startServerAt(t, id, "127.0.0.1:0", key, []uint16{echo.port}, nil, server.Options{})

	largeHeader := manualFrameHeader(protocol.Version, protocol.FrameAuth, 0, 0xFFFFFFFF)
	badVersion := manualFrameHeader(99, protocol.FrameAuth, 0, 32)
	reservedHeader := manualFrameHeader(protocol.Version, protocol.FrameAuth, 1, 32)
	cases := []struct {
		name     string
		write    func(t *testing.T, stream *quic.Stream)
		wantCode protocol.ErrorCode
	}{
		{
			name: "oversized auth length",
			write: func(t *testing.T, stream *quic.Stream) {
				writeStreamAll(t, stream, largeHeader)
			},
			wantCode: protocol.ErrCodeMalformed,
		},
		{
			name: "TCP request before authentication",
			write: func(t *testing.T, stream *quic.Stream) {
				if err := protocol.WriteFrame(stream, protocol.FrameTCPOpen, protocol.EncodeTCPPort(echo.port)); err != nil {
					t.Fatalf("write first frame: %v", err)
				}
			},
			wantCode: protocol.ErrCodeMalformed,
		},
		{
			name: "short auth payload",
			write: func(t *testing.T, stream *quic.Stream) {
				if err := protocol.WriteFrame(stream, protocol.FrameAuth, []byte("short")); err != nil {
					t.Fatalf("write short auth: %v", err)
				}
			},
			wantCode: protocol.ErrCodeMalformed,
		},
		{
			name: "bad protocol version",
			write: func(t *testing.T, stream *quic.Stream) {
				writeStreamAll(t, stream, badVersion)
			},
			wantCode: protocol.ErrCodeBadVersion,
		},
		{
			name: "reserved bits nonzero",
			write: func(t *testing.T, stream *quic.Stream) {
				writeStreamAll(t, stream, reservedHeader)
			},
			wantCode: protocol.ErrCodeMalformed,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := rawDial(t, si.addr, id.pin)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			stream, err := conn.OpenStreamSync(ctx)
			cancel()
			if err != nil {
				t.Fatalf("open first stream: %v", err)
			}
			tc.write(t, stream)
			frame, err := readFrameTimeout(stream, 2*time.Second)
			if err != nil {
				t.Fatalf("read rejection frame: %v", err)
			}
			if frame.Type != protocol.FrameError {
				t.Fatalf("rejection frame type = %d, want Error", frame.Type)
			}
			code, err := protocol.DecodeError(frame.Payload)
			if err != nil || code != tc.wantCode {
				t.Fatalf("rejection code = %v, err=%v, want %v", code, err, tc.wantCode)
			}
			_ = conn.CloseWithError(0, "test done")
		})
	}
	time.Sleep(150 * time.Millisecond)
	if echo.accepts.Load() != 0 {
		t.Fatalf("target accepted %d connections from unauthenticated requests, want 0", echo.accepts.Load())
	}
	if si.srv.Stats().MalformedDrops < 1 {
		t.Fatalf("MalformedDrops = %d, want >= 1", si.srv.Stats().MalformedDrops)
	}
}

func TestDefaultAuthTimeoutIsFiveSeconds(t *testing.T) {
	if server.DefaultAuthTimeout != 5*time.Second {
		t.Fatalf("DefaultAuthTimeout = %s, want 5s", server.DefaultAuthTimeout)
	}
	id := newTestIdentity(t)
	key := testKey(0x46)
	echo := startTCPEcho(t)
	si := startServerAt(t, id, "127.0.0.1:0", key, []uint16{echo.port}, nil, server.Options{})
	conn := rawDial(t, si.addr, id.pin)
	start := time.Now()
	select {
	case <-conn.Context().Done():
	case <-time.After(8 * time.Second):
		t.Fatal("server did not close connection that never authenticated within 8s")
	}
	elapsed := time.Since(start)
	if elapsed < 4*time.Second || elapsed > 7*time.Second {
		t.Fatalf("authentication timeout elapsed = %s, want about 5s", elapsed)
	}
	if echo.accepts.Load() != 0 {
		t.Fatalf("target accepted %d connections before authentication, want 0", echo.accepts.Load())
	}
}

func TestRawAuthenticatedPolicyEnforcement(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x47)
	tcpAllowed := startTCPEcho(t)
	tcpSecret := startTCPEcho(t)
	udpAllowed := startUDPEcho(t)
	udpSecret := startUDPEcho(t)
	si := startServerAt(t, id, "127.0.0.1:0", key,
		[]uint16{tcpAllowed.port}, []uint16{udpAllowed.port}, server.Options{})

	conn := rawDial(t, si.addr, id.pin)
	_, allowTCP, allowUDP := rawAuthOK(t, conn, key)
	if len(allowTCP) != 1 || allowTCP[0] != tcpAllowed.port {
		t.Fatalf("allowTCP = %v, want [%d]", allowTCP, tcpAllowed.port)
	}
	if len(allowUDP) != 1 || allowUDP[0] != udpAllowed.port {
		t.Fatalf("allowUDP = %v, want [%d]", allowUDP, udpAllowed.port)
	}

	// Forbidden TCP stream is rejected only for that stream.
	forbiddenStream := openTCPRequest(t, conn, tcpSecret.port)
	expectErrorCode(t, forbiddenStream, protocol.ErrCodeForbidden)
	forbiddenStream.CancelRead(0)
	forbiddenStream.CancelWrite(0)
	time.Sleep(120 * time.Millisecond)
	if tcpSecret.accepts.Load() != 0 {
		t.Fatalf("forbidden TCP target accepted %d connections, want 0", tcpSecret.accepts.Load())
	}

	// The same tunnel still forwards allowed TCP streams.
	allowedStream := openTCPRequest(t, conn, tcpAllowed.port)
	frame := readTCPResponse(t, allowedStream)
	if frame.Type != protocol.FrameTCPOK || len(frame.Payload) != 0 {
		t.Fatalf("allowed TCP response = %+v, want TCPOK", frame)
	}
	if _, err := allowedStream.Write([]byte("raw tcp")); err != nil {
		t.Fatalf("write allowed stream: %v", err)
	}
	if err := allowedStream.Close(); err != nil {
		t.Fatalf("half-close allowed stream: %v", err)
	}
	echoed, err := io.ReadAll(allowedStream)
	if err != nil || string(echoed) != "raw tcp" {
		t.Fatalf("allowed raw TCP echo = %q, %v", echoed, err)
	}

	// Forbidden UDP datagram is dropped silently and never reaches the target.
	if err := conn.SendDatagram(protocol.EncodeDatagram(udpSecret.port, 1, []byte("secret-udp"))); err != nil {
		t.Fatalf("send forbidden datagram: %v", err)
	}
	recvCtx, cancel := context.WithTimeout(conn.Context(), 250*time.Millisecond)
	_, recvErr := conn.ReceiveDatagram(recvCtx)
	cancel()
	if recvErr == nil {
		t.Fatal("received a response for a forbidden UDP datagram")
	}
	if !errors.Is(recvErr, context.DeadlineExceeded) {
		// A closed connection would also fail the test: the tunnel must stay alive.
		t.Fatalf("receive forbidden datagram error = %v, want deadline (silent drop)", recvErr)
	}
	if udpSecret.count.Load() != 0 {
		t.Fatalf("forbidden UDP target received %d datagrams, want 0", udpSecret.count.Load())
	}

	// Allowed UDP datagram still flows through the same tunnel.
	if err := conn.SendDatagram(protocol.EncodeDatagram(udpAllowed.port, 7, []byte("raw udp"))); err != nil {
		t.Fatalf("send allowed datagram: %v", err)
	}
	recvCtx, cancel = context.WithTimeout(conn.Context(), 2*time.Second)
	raw, err := conn.ReceiveDatagram(recvCtx)
	cancel()
	if err != nil {
		t.Fatalf("receive allowed datagram: %v", err)
	}
	port, sessionID, payload, err := protocol.DecodeDatagram(raw)
	if err != nil || port != udpAllowed.port || sessionID != 7 || string(payload) != "raw udp" {
		t.Fatalf("allowed UDP response port=%d id=%d payload=%q err=%v", port, sessionID, payload, err)
	}
	if udpSecret.count.Load() != 0 || udpAllowed.count.Load() != 1 {
		t.Fatalf("UDP target counts allowed=%d secret=%d", udpAllowed.count.Load(), udpSecret.count.Load())
	}
	stats := si.srv.Stats()
	if stats.ForbiddenDrops < 2 {
		t.Fatalf("ForbiddenDrops = %d, want >= 2 (one TCP + one UDP)", stats.ForbiddenDrops)
	}
}

func TestDifferentTunnelsSameSessionIDAreIsolated(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x4D)
	udpEcho := startUDPEcho(t)
	si := startServerAt(t, id, "127.0.0.1:0", key, nil, []uint16{udpEcho.port}, server.Options{})

	connA := rawDial(t, si.addr, id.pin)
	connB := rawDial(t, si.addr, id.pin)
	rawAuthOK(t, connA, key)
	rawAuthOK(t, connB, key)

	// Both independent tunnels deliberately use the same session ID "1" and
	// the same target port.
	if err := connA.SendDatagram(protocol.EncodeDatagram(udpEcho.port, 1, []byte("from-tunnel-A"))); err != nil {
		t.Fatalf("send A: %v", err)
	}
	if err := connB.SendDatagram(protocol.EncodeDatagram(udpEcho.port, 1, []byte("from-tunnel-B"))); err != nil {
		t.Fatalf("send B: %v", err)
	}

	receive := func(conn *quic.Conn, label string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(conn.Context(), 2*time.Second)
		defer cancel()
		raw, err := conn.ReceiveDatagram(ctx)
		if err != nil {
			t.Fatalf("receive on %s: %v", label, err)
		}
		port, sessionID, payload, err := protocol.DecodeDatagram(raw)
		if err != nil || port != udpEcho.port || sessionID != 1 {
			t.Fatalf("%s datagram header port=%d id=%d err=%v", label, port, sessionID, err)
		}
		switch label {
		case "A":
			if string(payload) != "from-tunnel-A" {
				t.Fatalf("tunnel A received cross-talk payload %q", payload)
			}
		case "B":
			if string(payload) != "from-tunnel-B" {
				t.Fatalf("tunnel B received cross-talk payload %q", payload)
			}
		}
	}
	receive(connA, "A")
	receive(connB, "B")

	// The server created one connected UDP socket per tunnel even though
	// (target port, session ID) are identical.
	srcs := udpEcho.sourceAddrs()
	if len(srcs) != 2 || srcs[0] == srcs[1] {
		t.Fatalf("target source sockets = %v, want two distinct sockets for two tunnels", srcs)
	}

	// A's existing session keeps working independently.
	if err := connA.SendDatagram(protocol.EncodeDatagram(udpEcho.port, 1, []byte("A-second"))); err != nil {
		t.Fatalf("send A second: %v", err)
	}
	ctx, cancel := context.WithTimeout(connA.Context(), 2*time.Second)
	raw, err := connA.ReceiveDatagram(ctx)
	cancel()
	if err != nil {
		t.Fatalf("receive A second: %v", err)
	}
	_, sessionID, payload, err := protocol.DecodeDatagram(raw)
	if err != nil || sessionID != 1 || string(payload) != "A-second" {
		t.Fatalf("A second response id=%d payload=%q err=%v", sessionID, payload, err)
	}
	if udpEcho.count.Load() != 3 {
		t.Fatalf("target datagram count = %d, want 3", udpEcho.count.Load())
	}
}

func TestCrossProtocolSamePortPermissionsAreIndependent(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x48)

	t.Run("TCP allowed UDP denied", func(t *testing.T) {
		port, tcpSvc, udpSvc := startDualEchoSamePort(t)
		si := startServerAt(t, id, "127.0.0.1:0", key, []uint16{port}, nil, server.Options{})
		conn := rawDial(t, si.addr, id.pin)
		_, allowTCP, allowUDP := rawAuthOK(t, conn, key)
		if len(allowTCP) != 1 || allowTCP[0] != port || len(allowUDP) != 0 {
			t.Fatalf("allow lists TCP=%v UDP=%v", allowTCP, allowUDP)
		}
		// Same numeric port as UDP is not permitted.
		if err := conn.SendDatagram(protocol.EncodeDatagram(port, 1, []byte("udp denied"))); err != nil {
			t.Fatalf("send UDP: %v", err)
		}
		recvCtx, cancel := context.WithTimeout(conn.Context(), 250*time.Millisecond)
		_, err := conn.ReceiveDatagram(recvCtx)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("denied UDP datagram receive error = %v, want deadline", err)
		}
		time.Sleep(80 * time.Millisecond)
		if udpSvc.count.Load() != 0 {
			t.Fatalf("denied UDP target received %d datagrams", udpSvc.count.Load())
		}
		// TCP on the same numeric port is allowed.
		stream := openTCPRequest(t, conn, port)
		frame := readTCPResponse(t, stream)
		if frame.Type != protocol.FrameTCPOK {
			t.Fatalf("allowed TCP response = %+v", frame)
		}
		if _, err := stream.Write([]byte("tcp ok")); err != nil {
			t.Fatal(err)
		}
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
		echoed, err := io.ReadAll(stream)
		if err != nil || string(echoed) != "tcp ok" {
			t.Fatalf("TCP echo = %q, %v", echoed, err)
		}
		if tcpSvc.accepts.Load() < 1 || udpSvc.count.Load() != 0 || si.srv.Stats().ForbiddenDrops < 1 {
			t.Fatalf("counts tcp=%d udp=%d forbidden=%d", tcpSvc.accepts.Load(), udpSvc.count.Load(), si.srv.Stats().ForbiddenDrops)
		}
	})

	t.Run("UDP allowed TCP denied", func(t *testing.T) {
		port, tcpSvc, udpSvc := startDualEchoSamePort(t)
		si := startServerAt(t, id, "127.0.0.1:0", key, nil, []uint16{port}, server.Options{})
		conn := rawDial(t, si.addr, id.pin)
		_, allowTCP, allowUDP := rawAuthOK(t, conn, key)
		if len(allowTCP) != 0 || len(allowUDP) != 1 || allowUDP[0] != port {
			t.Fatalf("allow lists TCP=%v UDP=%v", allowTCP, allowUDP)
		}
		// Same numeric port as TCP is not permitted.
		stream := openTCPRequest(t, conn, port)
		expectErrorCode(t, stream, protocol.ErrCodeForbidden)
		stream.CancelRead(0)
		stream.CancelWrite(0)
		time.Sleep(80 * time.Millisecond)
		if tcpSvc.accepts.Load() != 0 {
			t.Fatalf("denied TCP target accepted %d connections", tcpSvc.accepts.Load())
		}
		// UDP on the same numeric port is allowed.
		if err := conn.SendDatagram(protocol.EncodeDatagram(port, 2, []byte("udp ok"))); err != nil {
			t.Fatalf("send UDP: %v", err)
		}
		recvCtx, cancel := context.WithTimeout(conn.Context(), 2*time.Second)
		raw, err := conn.ReceiveDatagram(recvCtx)
		cancel()
		if err != nil {
			t.Fatalf("receive allowed UDP: %v", err)
		}
		p, sid, payload, err := protocol.DecodeDatagram(raw)
		if err != nil || p != port || sid != 2 || string(payload) != "udp ok" {
			t.Fatalf("UDP response port=%d id=%d payload=%q err=%v", p, sid, payload, err)
		}
		if udpSvc.count.Load() != 1 || tcpSvc.accepts.Load() != 0 || si.srv.Stats().ForbiddenDrops < 1 {
			t.Fatalf("counts tcp=%d udp=%d forbidden=%d", tcpSvc.accepts.Load(), udpSvc.count.Load(), si.srv.Stats().ForbiddenDrops)
		}
	})
}

func TestMalformedFramesAndDatagrams(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x49)
	tcpEcho := startTCPEcho(t)
	udpEcho := startUDPEcho(t)
	si := startServerAt(t, id, "127.0.0.1:0", key, []uint16{tcpEcho.port}, []uint16{udpEcho.port}, server.Options{})
	conn := rawDial(t, si.addr, id.pin)
	rawAuthOK(t, conn, key)

	portPayload := protocol.EncodeTCPPort(tcpEcho.port)
	badVersion := append(manualFrameHeader(2, protocol.FrameTCPOpen, 0, 2), portPayload...)
	reserved := append(manualFrameHeader(protocol.Version, protocol.FrameTCPOpen, 1, 2), portPayload...)
	oversized := manualFrameHeader(protocol.Version, protocol.FrameTCPOpen, 0, 0xFFFFFFFF)

	frameCases := []struct {
		name     string
		data     []byte
		closeWr  bool
		wantCode protocol.ErrorCode
	}{
		{"bad version", badVersion, false, protocol.ErrCodeBadVersion},
		{"reserved nonzero", reserved, false, protocol.ErrCodeMalformed},
		{"oversized declared length", oversized, false, protocol.ErrCodeMalformed},
		{"wrong frame type", func() []byte {
			var buf bytes.Buffer
			if err := protocol.WriteFrame(&buf, protocol.FrameTCPOK, nil); err != nil {
				t.Fatal(err)
			}
			return buf.Bytes()
		}(), false, protocol.ErrCodeMalformed},
		{"short TCPOpen payload", func() []byte {
			var buf bytes.Buffer
			if err := protocol.WriteFrame(&buf, protocol.FrameTCPOpen, []byte{1}); err != nil {
				t.Fatal(err)
			}
			return buf.Bytes()
		}(), false, protocol.ErrCodeMalformed},
		{"port zero", func() []byte {
			var buf bytes.Buffer
			if err := protocol.WriteFrame(&buf, protocol.FrameTCPOpen, []byte{0, 0}); err != nil {
				t.Fatal(err)
			}
			return buf.Bytes()
		}(), false, protocol.ErrCodeMalformed},
		{"truncated header", []byte{protocol.Version, protocol.FrameTCPOpen, 0}, true, protocol.ErrCodeMalformed},
	}
	for _, tc := range frameCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			stream, err := conn.OpenStreamSync(ctx)
			cancel()
			if err != nil {
				t.Fatalf("open stream: %v", err)
			}
			writeStreamAll(t, stream, tc.data)
			if tc.closeWr {
				_ = stream.Close()
			}
			frame, err := readFrameTimeout(stream, 2*time.Second)
			if err != nil {
				t.Fatalf("read malformed rejection: %v", err)
			}
			if frame.Type != protocol.FrameError {
				t.Fatalf("frame type = %d, want Error", frame.Type)
			}
			code, err := protocol.DecodeError(frame.Payload)
			if err != nil || code != tc.wantCode {
				t.Fatalf("error code = %v, %v; want %v", code, err, tc.wantCode)
			}
			stream.CancelRead(0)
			stream.CancelWrite(0)
		})
	}
	if tcpEcho.accepts.Load() != 0 {
		t.Fatalf("malformed TCP frames reached target (%d accepts)", tcpEcho.accepts.Load())
	}

	// A valid request still works after all malformed stream frames.
	valid := openTCPRequest(t, conn, tcpEcho.port)
	if frame := readTCPResponse(t, valid); frame.Type != protocol.FrameTCPOK {
		t.Fatalf("valid TCP response after malformed frames = %+v", frame)
	}
	if _, err := valid.Write([]byte("valid")); err != nil {
		t.Fatal(err)
	}
	_ = valid.Close()
	if echoed, err := io.ReadAll(valid); err != nil || string(echoed) != "valid" {
		t.Fatalf("valid TCP echo = %q, %v", echoed, err)
	}

	// Malformed control frames close the tunnel.
	conn2 := rawDial(t, si.addr, id.pin)
	control2, _, _ := rawAuthOK(t, conn2, key)
	if err := protocol.WriteFrame(control2, protocol.FramePing, nil); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	reply, err := readFrameTimeout(control2, 2*time.Second)
	if err != nil || reply.Type != protocol.FramePong || len(reply.Payload) != 0 {
		t.Fatalf("ping reply = %+v, %v", reply, err)
	}
	if err := protocol.WriteFrame(control2, protocol.FrameTCPOpen, []byte{0, 1}); err != nil {
		t.Fatalf("write invalid control frame: %v", err)
	}
	select {
	case <-conn2.Context().Done():
	case <-time.After(2 * time.Second):
		t.Fatal("tunnel was not closed after invalid control frame")
	}

	// Malformed datagrams are dropped without breaking the tunnel.
	before := si.srv.Stats().MalformedDrops
	malformedDatagrams := [][]byte{
		{protocol.DatagramVersion, protocol.DatagramTypeData, 0},
		func() []byte {
			b := make([]byte, protocol.DatagramHeaderLen)
			protocol.PutDatagramHeader(b, udpEcho.port, 1)
			b[0] = 9
			return b
		}(),
		func() []byte {
			b := make([]byte, protocol.DatagramHeaderLen)
			protocol.PutDatagramHeader(b, udpEcho.port, 1)
			b[1] = 9
			return b
		}(),
		{protocol.DatagramVersion, protocol.DatagramTypeData, 0, 0, 0, 0, 0, 1},
	}
	for _, b := range malformedDatagrams {
		if err := conn.SendDatagram(b); err != nil {
			t.Fatalf("send malformed datagram: %v", err)
		}
	}
	deadline := time.Now().Add(time.Second)
	for si.srv.Stats().MalformedDrops < before+uint64(len(malformedDatagrams)) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := si.srv.Stats().MalformedDrops; got < before+uint64(len(malformedDatagrams)) {
		t.Fatalf("MalformedDrops = %d, want >= %d", got, before+uint64(len(malformedDatagrams)))
	}
	if udpEcho.count.Load() != 0 {
		t.Fatalf("malformed datagrams reached UDP target (%d packets)", udpEcho.count.Load())
	}
	if err := conn.SendDatagram(protocol.EncodeDatagram(udpEcho.port, 55, []byte("valid datagram"))); err != nil {
		t.Fatalf("send valid datagram: %v", err)
	}
	recvCtx, cancel := context.WithTimeout(conn.Context(), 2*time.Second)
	raw, err := conn.ReceiveDatagram(recvCtx)
	cancel()
	if err != nil {
		t.Fatalf("receive valid datagram after malformed ones: %v", err)
	}
	p, sid, payload, err := protocol.DecodeDatagram(raw)
	if err != nil || p != udpEcho.port || sid != 55 || string(payload) != "valid datagram" {
		t.Fatalf("valid datagram response port=%d id=%d payload=%q err=%v", p, sid, payload, err)
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestLogsAreRateLimitedAndContainNoSecrets(t *testing.T) {
	id := newTestIdentity(t)
	goodKey := testKey(0x4A)
	wrongKey := testKey(0x4B)
	echo := startTCPEcho(t)
	secretPort := freeTCPPort(t)
	logBuf := &lockedBuffer{}
	si := startServerAt(t, id, "127.0.0.1:0", goodKey, []uint16{echo.port}, nil,
		server.Options{Logger: log.New(logBuf, "", 0)})

	conn := rawDial(t, si.addr, id.pin)
	rawAuthOK(t, conn, goodKey)
	for range 20 {
		stream := openTCPRequest(t, conn, secretPort)
		expectErrorCode(t, stream, protocol.ErrCodeForbidden)
		stream.CancelRead(0)
		stream.CancelWrite(0)
	}
	deadline := time.Now().Add(time.Second)
	for si.srv.Stats().ForbiddenDrops < 20 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := si.srv.Stats().ForbiddenDrops; got != 20 {
		t.Fatalf("ForbiddenDrops = %d, want 20", got)
	}
	logs := logBuf.String()
	if n := strings.Count(logs, "disallowed port"); n != 1 {
		t.Fatalf("forbidden-port log count = %d, want 1 due to rate limiting\nlogs:\n%s", n, logs)
	}

	for range 5 {
		badConn := rawDial(t, si.addr, id.pin)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		stream, err := badConn.OpenStreamSync(ctx)
		cancel()
		if err != nil {
			t.Fatalf("open wrong-key stream: %v", err)
		}
		if err := protocol.WriteFrame(stream, protocol.FrameAuth, wrongKey[:]); err != nil {
			t.Fatalf("write wrong key: %v", err)
		}
		expectErrorCode(t, stream, protocol.ErrCodeAuthFailed)
		_ = badConn.CloseWithError(0, "test done")
	}
	deadline = time.Now().Add(time.Second)
	for si.srv.Stats().AuthFailures < 5 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := si.srv.Stats().AuthFailures; got != 5 {
		t.Fatalf("AuthFailures = %d, want 5", got)
	}
	logs = logBuf.String()
	if n := strings.Count(logs, "authentication failed"); n != 1 {
		t.Fatalf("auth-failure log count = %d, want 1 due to rate limiting\nlogs:\n%s", n, logs)
	}
	if strings.Contains(logs, goodKey.Encode()) || strings.Contains(logs, wrongKey.Encode()) {
		t.Fatalf("logs leaked key material:\n%s", logs)
	}
	if strings.Contains(logs, string(wrongKey[:])) || strings.Contains(logs, string(goodKey[:])) {
		t.Fatalf("logs leaked raw key bytes:\n%s", logs)
	}
}

type noDatagramServer struct {
	addr   string
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

func startNoDatagramServer(t *testing.T, id *testIdentity) *noDatagramServer {
	t.Helper()
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen no-datagram server socket: %v", err)
	}
	tr := &quic.Transport{Conn: udpConn}
	ln, err := tr.Listen(id.tlsCfg, &quic.Config{
		EnableDatagrams:       false,
		Allow0RTT:             false,
		HandshakeIdleTimeout:  5 * time.Second,
		MaxIdleTimeout:        30 * time.Second,
		MaxIncomingStreams:    8,
		MaxIncomingUniStreams: -1,
	})
	if err != nil {
		_ = tr.Close()
		_ = udpConn.Close()
		t.Fatalf("listen no-datagram QUIC server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ns := &noDatagramServer{addr: ln.Addr().String(), cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(ns.done)
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go func(c *quic.Conn) {
				// Keep the connection alive until the client closes it.
				<-c.Context().Done()
			}(conn)
		}
	}()
	t.Cleanup(func() {
		ns.once.Do(func() {
			cancel()
			_ = ln.Close()
			<-ns.done
			_ = tr.Close()
			_ = udpConn.Close()
		})
	})
	return ns
}

func TestDatagramNegotiationFailureIsExplicit(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x4C)
	udpEcho := startUDPEcho(t)
	ns := startNoDatagramServer(t, id)
	localUDP := freeUDPPort(t)
	cfg := config.ClientConfig{
		Server:    ns.addr,
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		UDP:       []config.Mapping{{LocalPort: localUDP, TargetPort: udpEcho.port}},
	}
	ci := startClient(t, cfg, client.Options{})
	err := ci.waitDone(t, 4*time.Second)
	if err == nil || !client.IsPermanent(err) {
		t.Fatalf("error = %v, want permanent datagram negotiation failure", err)
	}
	if !strings.Contains(err.Error(), "does not support QUIC datagrams") {
		t.Fatalf("error = %v, want explicit datagram support message", err)
	}
	if udpEcho.count.Load() != 0 {
		t.Fatalf("target received %d datagrams despite failed negotiation", udpEcho.count.Load())
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(localUDP)})
	if err != nil {
		t.Fatalf("client bound local UDP listener despite negotiation failure: %v", err)
	}
	_ = conn.Close()
}

// Keep io import used if raw stream helpers change in this file.
var _ = io.EOF
