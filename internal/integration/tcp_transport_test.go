package integration

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"goporttunnel/internal/auth"
	"goporttunnel/internal/client"
	"goporttunnel/internal/config"
	"goporttunnel/internal/protocol"
	"goporttunnel/internal/server"
	"goporttunnel/internal/tcpmux"
)

func localAddrOn(ip string, port uint16) string {
	return net.JoinHostPort(ip, fmt.Sprint(port))
}

func ipv6LoopbackAvailable() bool {
	ln, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.ParseIP("::1"), Port: 0})
	if err != nil {
		return false
	}
	_ = ln.Close()
	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1"), Port: 0})
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// freeDualStackPort finds a TCP and UDP port that is free on both 127.0.0.1
// and ::1. Explicit tcp6/udp6 sockets are IPv6-only, so the four binds are
// independent aside from the shared port number.
func freeDualStackPort(t testing.TB) uint16 {
	t.Helper()
	start := 20000 + (os.Getpid()%500)*7
	for port := start; port < 60000; port++ {
		ok := func() bool {
			ln4, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
			if err != nil {
				return false
			}
			defer ln4.Close()
			ln6, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.ParseIP("::1"), Port: port})
			if err != nil {
				return false
			}
			defer ln6.Close()
			u4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
			if err != nil {
				return false
			}
			defer u4.Close()
			u6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1"), Port: port})
			if err != nil {
				return false
			}
			defer u6.Close()
			return true
		}()
		if ok {
			return uint16(port)
		}
	}
	t.Fatal("could not find a port free on IPv4 and IPv6 loopback")
	return 0
}

func freeTCPPortOn(t testing.TB, network string, ip string) uint16 {
	t.Helper()
	ln, err := net.ListenTCP(network, &net.TCPAddr{IP: net.ParseIP(ip), Port: 0})
	if err != nil {
		t.Fatalf("allocate %s port on %s: %v", network, ip, err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	return port
}

func dialRawTCPTunnel(t testing.TB, addr string, id *testIdentity, pin auth.Pin, key auth.Key) (*tls.Conn, *tcpmux.Session) {
	t.Helper()
	tlsCfg, _ := auth.ClientTCPTLSConfig(pin)
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 3 * time.Second},
		Config:    tlsCfg,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("raw TCP tunnel dial %s: %v", addr, err)
	}
	conn, ok := raw.(*tls.Conn)
	if !ok {
		_ = raw.Close()
		t.Fatal("dial did not return a TLS connection")
	}
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteFrame(conn, protocol.FrameAuth, key[:]); err != nil {
		t.Fatalf("write raw auth: %v", err)
	}
	frame, err := protocol.ReadFrame(conn, protocol.MaxFramePayload)
	if err != nil {
		t.Fatalf("read raw auth response: %v", err)
	}
	if frame.Type != protocol.FrameAuthOK {
		t.Fatalf("raw auth frame type = %d, want AuthOK", frame.Type)
	}
	_ = conn.SetDeadline(time.Time{})
	sess := tcpmux.NewClient(conn, tcpmux.Config{MaxStreams: 16, AcceptBacklog: 16})
	t.Cleanup(func() {
		_ = sess.Close()
		_ = conn.Close()
	})
	return conn, sess
}

func readFrameWithTimeout(t testing.TB, stream *tcpmux.Stream, timeout time.Duration) protocol.Frame {
	t.Helper()
	_ = stream.SetReadDeadline(time.Now().Add(timeout))
	frame, err := protocol.ReadFrame(stream, protocol.MaxDatagramPayload)
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	return frame
}

func TestTCPTransportTCPAndUDPForwarding(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x51)
	tcpEcho := startTCPEcho(t)
	udpEcho := startUDPEcho(t)
	si := startServerConfig(t, id, config.ServerConfig{
		Listen:    []string{"127.0.0.1:0"},
		ListenTCP: []string{"127.0.0.1:0"},
		Key:       key,
		AllowTCP:  []uint16{tcpEcho.port},
		AllowUDP:  []uint16{udpEcho.port},
	}, server.Options{})
	addrs := si.ep.Addrs()
	if len(addrs) != 2 {
		t.Fatalf("server bound %d addresses, want 2", len(addrs))
	}
	tcpTunnelAddr := addrs[1].String()

	localTCP := freeTCPPort(t)
	localUDP := freeUDPPort(t)
	cfg := config.ClientConfig{
		Server:    tcpTunnelAddr,
		Transport: config.TransportTCP,
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		TCP:       []config.Mapping{{LocalPort: localTCP, TargetPort: tcpEcho.port}},
		UDP:       []config.Mapping{{LocalPort: localUDP, TargetPort: udpEcho.port}},
	}
	ci := startClient(t, cfg, client.Options{})
	waitListenersBound(t, cfg, ci)

	// Large TCP payload exercises mux flow-control window updates end to end.
	payload := bytes.Repeat([]byte("tcp-transport-payload-0123456789abcdef"), 16384)
	resp := tcpRoundTrip(t, localTCPAddr(localTCP), payload, 20*time.Second)
	if !bytes.Equal(resp, payload) {
		t.Fatalf("TCP over TCP transport response mismatch: got %d bytes, want %d", len(resp), len(payload))
	}

	// Concurrent TCP exchanges with distinct content.
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for i := range 4 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			want := bytes.Repeat([]byte(fmt.Sprintf("concurrent-%d|", i)), 512)
			got, err := tcpExchange(localTCPAddr(localTCP), want, 8*time.Second)
			if err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, want) {
				errCh <- fmt.Errorf("concurrent %d mismatch", i)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// UDP datagrams over the framed carrier stream: multiple sources and a
	// payload larger than one mux data frame (32 KiB).
	srcA := udpSourceDial(t, localTCPAddr(localUDP))
	srcB := udpSourceDial(t, localTCPAddr(localUDP))
	small := []byte("udp-over-tcp-a")
	respA, err := udpSourceRoundTrip(t, srcA, small, 5*time.Second)
	if err != nil || !bytes.Equal(respA, small) {
		t.Fatalf("UDP source A response = %q, %v", respA, err)
	}
	respB, err := udpSourceRoundTrip(t, srcB, []byte("udp-over-tcp-b"), 5*time.Second)
	if err != nil || string(respB) != "udp-over-tcp-b" {
		t.Fatalf("UDP source B response = %q, %v", respB, err)
	}
	large := bytes.Repeat([]byte("udp-large-"), 4000)
	respLarge, err := udpSourceRoundTrip(t, srcA, large, 5*time.Second)
	if err != nil || !bytes.Equal(respLarge, large) {
		t.Fatalf("large UDP over TCP transport response mismatch: got %d bytes, err=%v", len(respLarge), err)
	}
	if !bytes.Equal(respLarge, large) {
		t.Fatal("large UDP payload was altered")
	}
}

func TestTCPTransportHalfCloseBothDirections(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x52)
	drain := startTCPDrainReply(t)
	greeting := startTCPGreeting(t)
	si := startServerConfig(t, id, config.ServerConfig{
		ListenTCP: []string{"127.0.0.1:0"},
		Key:       key,
		AllowTCP:  []uint16{drain.port, greeting.port},
	}, server.Options{})
	tcpTunnelAddr := si.ep.Addrs()[0].String()

	localDrain := freeTCPPort(t)
	localGreeting := freeTCPPort(t)
	cfg := config.ClientConfig{
		Server:    tcpTunnelAddr,
		Transport: config.TransportTCP,
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		TCP: []config.Mapping{
			{LocalPort: localDrain, TargetPort: drain.port},
			{LocalPort: localGreeting, TargetPort: greeting.port},
		},
	}
	ci := startClient(t, cfg, client.Options{})
	waitListenersBound(t, cfg, ci)

	// Client half-closes; target replies afterward.
	payload := bytes.Repeat([]byte("drain-request-"), 20000)
	resp := tcpRoundTrip(t, localTCPAddr(localDrain), payload, 15*time.Second)
	want := append([]byte("reply:"), payload...)
	if !bytes.Equal(resp, want) {
		t.Fatalf("client half-close response mismatch: got %d bytes, want %d", len(resp), len(want))
	}

	// Target half-closes first; client keeps sending in the other direction.
	conn, err := net.DialTimeout("tcp", localTCPAddr(localGreeting), 3*time.Second)
	if err != nil {
		t.Fatalf("dial greeting mapping: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	greetingBytes, err := io.ReadAll(conn)
	if err != nil || string(greetingBytes) != "greeting" {
		t.Fatalf("greeting = %q, %v", greetingBytes, err)
	}
	after := []byte("data after target half-close over TCP transport")
	if _, err := conn.Write(after); err != nil {
		t.Fatalf("write after target half-close: %v", err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("client close write: %v", err)
	}
	select {
	case got := <-greeting.received:
		if !bytes.Equal(got, after) {
			t.Fatalf("greeting service received %q, want %q", got, after)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("greeting service did not receive post-half-close data")
	}
}

func TestTCPTransportStreamLimit(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x53)
	echo := startTCPEcho(t)
	si := startServerConfig(t, id, config.ServerConfig{
		ListenTCP: []string{"127.0.0.1:0"},
		Key:       key,
		AllowTCP:  []uint16{echo.port},
	}, server.Options{MaxTCPStreams: 1})
	tcpTunnelAddr := si.ep.Addrs()[0].String()

	localTCP := freeTCPPort(t)
	cfg := config.ClientConfig{
		Server:    tcpTunnelAddr,
		Transport: config.TransportTCP,
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		TCP:       []config.Mapping{{LocalPort: localTCP, TargetPort: echo.port}},
	}
	ci := startClient(t, cfg, client.Options{})
	waitListenersBound(t, cfg, ci)

	live, err := net.DialTimeout("tcp", localTCPAddr(localTCP), 3*time.Second)
	if err != nil {
		t.Fatalf("dial live connection: %v", err)
	}
	defer live.Close()
	_ = live.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := live.Write([]byte("hold")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(live, buf); err != nil || string(buf) != "hold" {
		t.Fatalf("live echo = %q, %v", buf, err)
	}

	if resp, err := tcpExchange(localTCPAddr(localTCP), []byte("second"), 3*time.Second); err == nil && string(resp) == "second" {
		t.Fatal("second stream was not rejected by MaxTCPStreams=1")
	}
	deadline := time.Now().Add(2 * time.Second)
	for si.srv.Stats().LimitDrops < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if si.srv.Stats().LimitDrops < 1 {
		t.Fatal("server LimitDrops did not count rejected TCP stream")
	}

	_ = live.Close()
	restored := false
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := tcpExchange(localTCPAddr(localTCP), []byte("after-release"), time.Second)
		if err == nil && string(resp) == "after-release" {
			restored = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !restored {
		t.Fatal("stream capacity was not restored after the live connection closed")
	}
}

func TestTCPTransportWrongKeyAndPin(t *testing.T) {
	id := newTestIdentity(t)
	otherID := newTestIdentity(t)
	key := testKey(0x54)
	echo := startTCPEcho(t)
	si := startServerConfig(t, id, config.ServerConfig{
		ListenTCP: []string{"127.0.0.1:0"},
		Key:       key,
		AllowTCP:  []uint16{echo.port},
	}, server.Options{})
	tcpTunnelAddr := si.ep.Addrs()[0].String()

	// Wrong shared key: authentication rejected, listener never bound.
	localTCP := freeTCPPort(t)
	cfg := config.ClientConfig{
		Server:    tcpTunnelAddr,
		Transport: config.TransportTCP,
		Key:       testKey(0x55),
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		TCP:       []config.Mapping{{LocalPort: localTCP, TargetPort: echo.port}},
	}
	ci := startClient(t, cfg, client.Options{})
	err := ci.waitDone(t, 5*time.Second)
	if err == nil || !client.IsPermanent(err) || !strings.Contains(err.Error(), "authentication rejected") {
		t.Fatalf("wrong key client error = %v, want permanent authentication rejection", err)
	}
	if ln, lerr := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(localTCP)}); lerr != nil {
		t.Fatalf("local port was not free after failed authentication: %v", lerr)
	} else {
		_ = ln.Close()
	}
	deadline := time.Now().Add(2 * time.Second)
	for si.srv.Stats().AuthFailures < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if si.srv.Stats().AuthFailures < 1 {
		t.Fatal("server did not count the failed TCP transport authentication")
	}

	// Wrong certificate pin: TLS handshake fails and is permanent.
	localTCP2 := freeTCPPort(t)
	cfg2 := config.ClientConfig{
		Server:    tcpTunnelAddr,
		Transport: config.TransportTCP,
		Key:       key,
		ServerPin: otherID.pin,
		Bind:      []string{"127.0.0.1"},
		TCP:       []config.Mapping{{LocalPort: localTCP2, TargetPort: echo.port}},
	}
	ci2 := startClient(t, cfg2, client.Options{})
	err = ci2.waitDone(t, 5*time.Second)
	if err == nil || !client.IsPermanent(err) || !strings.Contains(err.Error(), "certificate verification failed") {
		t.Fatalf("wrong pin client error = %v, want permanent certificate failure", err)
	}
	if ln, lerr := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(localTCP2)}); lerr != nil {
		t.Fatalf("local port was not free after failed certificate verification: %v", lerr)
	} else {
		_ = ln.Close()
	}
}

func TestTCPTransportAuthTimeout(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x56)
	si := startServerConfig(t, id, config.ServerConfig{
		ListenTCP: []string{"127.0.0.1:0"},
		Key:       key,
	}, server.Options{AuthTimeout: 250 * time.Millisecond})
	raw, err := net.DialTimeout("tcp", si.ep.Addrs()[0].String(), 2*time.Second)
	if err != nil {
		t.Fatalf("raw TCP dial: %v", err)
	}
	defer raw.Close()
	if err := raw.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	var b [1]byte
	if _, err := raw.Read(b[:]); err == nil || isTimeout(err) {
		t.Fatalf("unauthenticated TCP connection read = %v, want closed", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("server took %s to close unauthenticated TCP connection", elapsed)
	}
}

func TestTCPTransportBypassDenied(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x57)
	allowedTCP := startTCPEcho(t)
	deniedTCP := startTCPEcho(t)
	allowedUDP := startUDPEcho(t)
	deniedUDP := startUDPEcho(t)
	si := startServerConfig(t, id, config.ServerConfig{
		ListenTCP: []string{"127.0.0.1:0"},
		Key:       key,
		AllowTCP:  []uint16{allowedTCP.port},
		AllowUDP:  []uint16{allowedUDP.port},
	}, server.Options{})
	_, sess := dialRawTCPTunnel(t, si.ep.Addrs()[0].String(), id, id.pin, key)

	// Directly request a TCP port outside allow_tcp.
	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("open raw TCP stream: %v", err)
	}
	if err := protocol.WriteFrame(st, protocol.FrameTCPOpen, protocol.EncodeTCPPort(deniedTCP.port)); err != nil {
		t.Fatalf("write raw TCPOpen: %v", err)
	}
	frame := readFrameWithTimeout(t, st, 3*time.Second)
	if frame.Type != protocol.FrameError {
		t.Fatalf("denied TCP request frame type = %d, want Error", frame.Type)
	}
	code, err := protocol.DecodeError(frame.Payload)
	if err != nil || code != protocol.ErrCodeForbidden {
		t.Fatalf("denied TCP request code = %v, %v; want forbidden", code, err)
	}
	st.Abort()
	if deniedTCP.accepts.Load() != 0 {
		t.Fatal("denied TCP service received a connection")
	}

	// Directly send a UDP datagram for a port outside allow_udp.
	ust, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("open raw UDP stream: %v", err)
	}
	if err := protocol.WriteFrame(ust, protocol.FrameUDPStream, nil); err != nil {
		t.Fatalf("write UDPStream: %v", err)
	}
	raw := protocol.EncodeDatagram(deniedUDP.port, 1, []byte("denied"))
	if err := protocol.WriteFrameLimit(ust, protocol.FrameDatagram, raw, protocol.MaxDatagramPayload); err != nil {
		t.Fatalf("write denied datagram: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if deniedUDP.count.Load() != 0 {
		t.Fatal("denied UDP service received a datagram")
	}
	if si.srv.Stats().ForbiddenDrops < 2 {
		t.Fatalf("ForbiddenDrops = %d, want at least 2", si.srv.Stats().ForbiddenDrops)
	}

	// Allowed target still works through the same raw tunnel.
	st2, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("open allowed TCP stream: %v", err)
	}
	if err := protocol.WriteFrame(st2, protocol.FrameTCPOpen, protocol.EncodeTCPPort(allowedTCP.port)); err != nil {
		t.Fatalf("write allowed TCPOpen: %v", err)
	}
	okFrame := readFrameWithTimeout(t, st2, 3*time.Second)
	if okFrame.Type != protocol.FrameTCPOK || len(okFrame.Payload) != 0 {
		t.Fatalf("allowed TCPOpen response type = %d, want TCPOK", okFrame.Type)
	}
	st2.Abort()
	ust.Abort()
}

func TestTCPTransportMalformedStreamRejected(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x58)
	si := startServerConfig(t, id, config.ServerConfig{
		ListenTCP: []string{"127.0.0.1:0"},
		Key:       key,
	}, server.Options{})
	_, sess := dialRawTCPTunnel(t, si.ep.Addrs()[0].String(), id, id.pin, key)

	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	// A first frame that is not TCPOpen, Ping, or UDPStream is rejected.
	if err := protocol.WriteFrame(st, protocol.FrameAuthOK, nil); err != nil {
		t.Fatalf("write malformed first frame: %v", err)
	}
	frame := readFrameWithTimeout(t, st, 3*time.Second)
	if frame.Type != protocol.FrameError {
		t.Fatalf("malformed stream response type = %d, want Error", frame.Type)
	}
	code, err := protocol.DecodeError(frame.Payload)
	if err != nil || code != protocol.ErrCodeMalformed {
		t.Fatalf("malformed stream code = %v, %v, want malformed", code, err)
	}
	deadline := time.Now().Add(time.Second)
	for si.srv.Stats().MalformedDrops < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if si.srv.Stats().MalformedDrops < 1 {
		t.Fatal("server did not count malformed stream frame")
	}
}

func TestTCPTransportReconnectAfterServerRestart(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x59)
	tcpEcho := startTCPEcho(t)
	udpEcho := startUDPEcho(t)
	listenPort := freeTCPPort(t)
	listenAddr := localAddrOn("127.0.0.1", listenPort)
	srvCfg := config.ServerConfig{
		ListenTCP: []string{listenAddr},
		Key:       key,
		AllowTCP:  []uint16{tcpEcho.port},
		AllowUDP:  []uint16{udpEcho.port},
	}
	si := startServerConfig(t, id, srvCfg, server.Options{})
	if got := si.ep.Addrs()[0].String(); got != listenAddr {
		t.Fatalf("server bound %s, want %s", got, listenAddr)
	}

	localTCP := freeTCPPort(t)
	localUDP := freeUDPPort(t)
	cfg := config.ClientConfig{
		Server:    listenAddr,
		Transport: config.TransportTCP,
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		TCP:       []config.Mapping{{LocalPort: localTCP, TargetPort: tcpEcho.port}},
		UDP:       []config.Mapping{{LocalPort: localUDP, TargetPort: udpEcho.port}},
	}
	ci := startClient(t, cfg, client.Options{})
	waitListenersBound(t, cfg, ci)

	if got := tcpRoundTrip(t, localTCPAddr(localTCP), []byte("before-tcp"), 3*time.Second); string(got) != "before-tcp" {
		t.Fatalf("TCP before restart = %q", got)
	}
	udpSrc := udpSourceDial(t, localTCPAddr(localUDP))
	if resp, err := udpSourceRoundTrip(t, udpSrc, []byte("before-udp"), 3*time.Second); err != nil || string(resp) != "before-udp" {
		t.Fatalf("UDP before restart = %q, %v", resp, err)
	}

	live, err := net.DialTimeout("tcp", localTCPAddr(localTCP), 3*time.Second)
	if err != nil {
		t.Fatalf("dial live connection: %v", err)
	}
	defer live.Close()
	_ = live.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := live.Write([]byte("live")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(live, buf); err != nil || string(buf) != "live" {
		t.Fatalf("live echo = %q, %v", buf, err)
	}

	si.stop(t)
	probe, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(listenPort)})
	if err != nil {
		t.Fatalf("server TCP port was not released after stop: %v", err)
	}
	_ = probe.Close()

	_ = live.SetReadDeadline(time.Now().Add(4 * time.Second))
	if n, err := live.Read(buf[:1]); err == nil || n != 0 || isTimeout(err) {
		t.Fatalf("long-lived TCP connection after TCP tunnel drop: n=%d err=%v, want closed", n, err)
	}

	si2 := startServerConfig(t, id, srvCfg, server.Options{})
	deadline := time.Now().Add(10 * time.Second)
	reconnected := false
	for time.Now().Before(deadline) {
		resp, err := tcpExchange(localTCPAddr(localTCP), []byte("after-tcp"), time.Second)
		if err == nil && string(resp) == "after-tcp" {
			reconnected = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !reconnected {
		t.Fatal("client did not restore mappings after TCP server restart")
	}
	if resp, err := udpSourceRoundTrip(t, udpSrc, []byte("after-udp"), 3*time.Second); err != nil || string(resp) != "after-udp" {
		t.Fatalf("UDP after TCP reconnect = %q, %v", resp, err)
	}

	if err := ci.stop(t); err != nil {
		t.Fatalf("client Run returned error on shutdown: %v", err)
	}
	tcpLn, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(localTCP)})
	if err != nil {
		t.Fatalf("local TCP port not released after client stop: %v", err)
	}
	_ = tcpLn.Close()
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(localUDP)})
	if err != nil {
		t.Fatalf("local UDP port not released after client stop: %v", err)
	}
	_ = udpConn.Close()

	si2.stop(t)
	probe, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(listenPort)})
	if err != nil {
		t.Fatalf("server TCP port was not released after second stop: %v", err)
	}
	_ = probe.Close()
}

func TestDualStackMultiListenAndSameLocalPort(t *testing.T) {
	if !ipv6LoopbackAvailable() {
		t.Skip("IPv6 loopback is not available on this host")
	}
	id := newTestIdentity(t)
	key := testKey(0x5A)
	tcpEcho := startTCPEcho(t)
	udpEcho := startUDPEcho(t)
	si := startServerConfig(t, id, config.ServerConfig{
		Listen:    []string{"127.0.0.1:0", "[::1]:0"},
		ListenTCP: []string{"127.0.0.1:0", "[::1]:0"},
		Key:       key,
		AllowTCP:  []uint16{tcpEcho.port},
		AllowUDP:  []uint16{udpEcho.port},
	}, server.Options{})
	addrs := si.ep.Addrs()
	if len(addrs) != 4 {
		t.Fatalf("server bound %d addresses, want 4", len(addrs))
	}
	udp4Addr, udp6Addr := addrs[0], addrs[1]
	tcp4Addr, tcp6Addr := addrs[2], addrs[3]
	if ua, ok := udp4Addr.(*net.UDPAddr); !ok || ua.IP.To4() == nil {
		t.Fatalf("address 0 = %v, want IPv4 UDP", udp4Addr)
	}
	if ua, ok := udp6Addr.(*net.UDPAddr); !ok || ua.IP.To4() != nil {
		t.Fatalf("address 1 = %v, want IPv6 UDP", udp6Addr)
	}
	if ta, ok := tcp4Addr.(*net.TCPAddr); !ok || ta.IP.To4() == nil {
		t.Fatalf("address 2 = %v, want IPv4 TCP", tcp4Addr)
	}
	if ta, ok := tcp6Addr.(*net.TCPAddr); !ok || ta.IP.To4() != nil {
		t.Fatalf("address 3 = %v, want IPv6 TCP", tcp6Addr)
	}

	// Two clients on different loopback addresses (simulating different
	// hosts) use the same local port for the same remote TCP and UDP ports.
	samePort := freeDualStackPort(t)
	cfgV4 := config.ClientConfig{
		Server:    udp4Addr.String(),
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		TCP:       []config.Mapping{{LocalPort: samePort, TargetPort: tcpEcho.port}},
		UDP:       []config.Mapping{{LocalPort: samePort, TargetPort: udpEcho.port}},
	}
	cfgV6 := config.ClientConfig{
		Server:    udp6Addr.String(),
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"::1"},
		TCP:       []config.Mapping{{LocalPort: samePort, TargetPort: tcpEcho.port}},
		UDP:       []config.Mapping{{LocalPort: samePort, TargetPort: udpEcho.port}},
	}
	ciV4 := startClient(t, cfgV4, client.Options{})
	ciV6 := startClient(t, cfgV6, client.Options{})
	waitListenersBound(t, cfgV4, ciV4)
	waitListenersBound(t, cfgV6, ciV6)

	v4Payload := []byte("same-local-port-ipv4")
	v6Payload := []byte("same-local-port-ipv6")
	if got := tcpRoundTrip(t, localAddrOn("127.0.0.1", samePort), v4Payload, 5*time.Second); !bytes.Equal(got, v4Payload) {
		t.Fatalf("IPv4 client TCP response = %q", got)
	}
	if got := tcpRoundTrip(t, localAddrOn("::1", samePort), v6Payload, 5*time.Second); !bytes.Equal(got, v6Payload) {
		t.Fatalf("IPv6 client TCP response = %q", got)
	}
	udp4Src := udpSourceDial(t, localAddrOn("127.0.0.1", samePort))
	if resp, err := udpSourceRoundTrip(t, udp4Src, []byte("udp-v4-same-port"), 5*time.Second); err != nil || string(resp) != "udp-v4-same-port" {
		t.Fatalf("IPv4 client UDP response = %q, %v", resp, err)
	}
	udp6Src := udpSourceDial(t, localAddrOn("::1", samePort))
	if resp, err := udpSourceRoundTrip(t, udp6Src, []byte("udp-v6-same-port"), 5*time.Second); err != nil || string(resp) != "udp-v6-same-port" {
		t.Fatalf("IPv6 client UDP response = %q, %v", resp, err)
	}

	// TCP transport over the IPv6 listen_tcp endpoint.
	tcpTransportCfg := config.ClientConfig{
		Server:    tcp6Addr.String(),
		Transport: config.TransportTCP,
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		TCP:       []config.Mapping{{LocalPort: freeTCPPort(t), TargetPort: tcpEcho.port}},
		UDP:       []config.Mapping{{LocalPort: freeUDPPort(t), TargetPort: udpEcho.port}},
	}
	ciTCP := startClient(t, tcpTransportCfg, client.Options{})
	waitListenersBound(t, tcpTransportCfg, ciTCP)
	tcpLocal := tcpTransportCfg.TCP[0].LocalPort
	udpLocal := tcpTransportCfg.UDP[0].LocalPort
	if got := tcpRoundTrip(t, localTCPAddr(tcpLocal), []byte("tcp-via-ipv6-tcp-endpoint"), 5*time.Second); string(got) != "tcp-via-ipv6-tcp-endpoint" {
		t.Fatalf("TCP via IPv6 TCP endpoint response = %q", got)
	}
	src := udpSourceDial(t, localTCPAddr(udpLocal))
	if resp, err := udpSourceRoundTrip(t, src, []byte("udp-via-ipv6-tcp-endpoint"), 5*time.Second); err != nil || string(resp) != "udp-via-ipv6-tcp-endpoint" {
		t.Fatalf("UDP via IPv6 TCP endpoint response = %q, %v", resp, err)
	}
}

func TestClientMultiBindAddresses(t *testing.T) {
	if !ipv6LoopbackAvailable() {
		t.Skip("IPv6 loopback is not available on this host")
	}
	id := newTestIdentity(t)
	key := testKey(0x5B)
	tcpEcho := startTCPEcho(t)
	udpEcho := startUDPEcho(t)
	si := startServerAt(t, id, "127.0.0.1:0", key, []uint16{tcpEcho.port}, []uint16{udpEcho.port}, server.Options{})
	port := freeDualStackPort(t)
	cfg := config.ClientConfig{
		Server:    si.addr,
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1", "::1"},
		TCP:       []config.Mapping{{LocalPort: port, TargetPort: tcpEcho.port}},
		UDP:       []config.Mapping{{LocalPort: port, TargetPort: udpEcho.port}},
	}
	ci := startClient(t, cfg, client.Options{})
	waitListenersBound(t, cfg, ci)

	if got := tcpRoundTrip(t, localAddrOn("127.0.0.1", port), []byte("multi-bind-v4"), 5*time.Second); string(got) != "multi-bind-v4" {
		t.Fatalf("multi-bind IPv4 TCP = %q", got)
	}
	if got := tcpRoundTrip(t, localAddrOn("::1", port), []byte("multi-bind-v6"), 5*time.Second); string(got) != "multi-bind-v6" {
		t.Fatalf("multi-bind IPv6 TCP = %q", got)
	}
	src4 := udpSourceDial(t, localAddrOn("127.0.0.1", port))
	if resp, err := udpSourceRoundTrip(t, src4, []byte("multi-udp-v4"), 5*time.Second); err != nil || string(resp) != "multi-udp-v4" {
		t.Fatalf("multi-bind IPv4 UDP = %q, %v", resp, err)
	}
	src6 := udpSourceDial(t, localAddrOn("::1", port))
	if resp, err := udpSourceRoundTrip(t, src6, []byte("multi-udp-v6"), 5*time.Second); err != nil || string(resp) != "multi-udp-v6" {
		t.Fatalf("multi-bind IPv6 UDP = %q, %v", resp, err)
	}
}
