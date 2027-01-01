package integration

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"goporttunnel/internal/client"
	"goporttunnel/internal/config"
	"goporttunnel/internal/server"
)

func allocTCPPorts(t testing.TB, count int, used map[uint16]struct{}) []uint16 {
	t.Helper()
	ports := make([]uint16, 0, count)
	for len(ports) < count {
		p := freeTCPPort(t)
		if _, exists := used[p]; exists {
			continue
		}
		used[p] = struct{}{}
		ports = append(ports, p)
	}
	return ports
}

func allocUDPPorts(t testing.TB, count int, used map[uint16]struct{}) []uint16 {
	t.Helper()
	ports := make([]uint16, 0, count)
	for len(ports) < count {
		p := freeUDPPort(t)
		if _, exists := used[p]; exists {
			continue
		}
		used[p] = struct{}{}
		ports = append(ports, p)
	}
	return ports
}

func udpOneShot(localAddr string, payload []byte, timeout time.Duration) ([]byte, error) {
	addr, err := net.ResolveUDPAddr("udp4", localAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := conn.Write(payload); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), buf[:n]...), nil
}

func TestTwoClientsFourTCPEachAndUDPConcurrent(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x31)
	tcpSvcs := make([]*tcpEchoService, 4)
	allowTCP := make([]uint16, 4)
	for i := range tcpSvcs {
		tcpSvcs[i] = startTCPEcho(t)
		allowTCP[i] = tcpSvcs[i].port
	}
	udpSvc := startUDPEcho(t)
	si := startServerAt(t, id, "127.0.0.1:0", key, allowTCP, []uint16{udpSvc.port}, server.Options{})

	usedTCP := make(map[uint16]struct{})
	usedUDP := make(map[uint16]struct{})
	for _, p := range allowTCP {
		usedTCP[p] = struct{}{}
	}
	usedUDP[udpSvc.port] = struct{}{}

	clients := make([]*clientInstance, 2)
	cfgs := make([]config.ClientConfig, 2)
	for ci := range clients {
		localTCP := allocTCPPorts(t, 4, usedTCP)
		localUDP := allocUDPPorts(t, 1, usedUDP)[0]
		cfg := config.ClientConfig{
			Server:    si.addr,
			Key:       key,
			ServerPin: id.pin,
			Bind:      []string{"127.0.0.1"},
			UDP:       []config.Mapping{{LocalPort: localUDP, TargetPort: udpSvc.port}},
		}
		for i := range localTCP {
			cfg.TCP = append(cfg.TCP, config.Mapping{LocalPort: localTCP[i], TargetPort: allowTCP[i]})
		}
		cfgs[ci] = cfg
	}
	for ci := range clients {
		clients[ci] = startClient(t, cfgs[ci], client.Options{})
		waitListenersBound(t, cfgs[ci], clients[ci])
	}

	results := make(chan error, 128)
	var wg sync.WaitGroup
	for ci, cfg := range cfgs {
		for mi, m := range cfg.TCP {
			for seq := range 3 {
				payload := bytes.Repeat([]byte(fmt.Sprintf("C%d-TCP%d-TGT%d-SEQ%d|", ci, mi, m.TargetPort, seq)), 64)
				wg.Add(1)
				go func(localPort, targetPort uint16, payload []byte) {
					defer wg.Done()
					resp, err := tcpExchange(localTCPAddr(localPort), payload, 8*time.Second)
					if err != nil {
						results <- fmt.Errorf("client local %d target %d: %w", localPort, targetPort, err)
						return
					}
					if !bytes.Equal(resp, payload) {
						results <- fmt.Errorf("client local %d target %d: response mismatch (got %d bytes, want %d)", localPort, targetPort, len(resp), len(payload))
					}
				}(m.LocalPort, m.TargetPort, payload)
			}
		}
		for seq := range 4 {
			payload := bytes.Repeat([]byte(fmt.Sprintf("C%d-UDP-TGT%d-SRC%d|", ci, cfg.UDP[0].TargetPort, seq)), 16)
			wg.Add(1)
			go func(localPort uint16, payload []byte) {
				defer wg.Done()
				resp, err := udpOneShot(localTCPAddr(localPort), payload, 8*time.Second)
				if err != nil {
					results <- fmt.Errorf("client UDP local %d: %w", localPort, err)
					return
				}
				if !bytes.Equal(resp, payload) {
					results <- fmt.Errorf("client UDP local %d: response mismatch (got %q, want %q)", localPort, resp, payload)
				}
			}(cfg.UDP[0].LocalPort, payload)
		}
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Error(err)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	if udpSvc.count.Load() < 8 {
		t.Fatalf("UDP target received %d packets, want at least 8", udpSvc.count.Load())
	}
}

func TestTCPHalfCloseClientToServer(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x32)
	svc := startTCPDrainReply(t)
	si := startServerAt(t, id, "127.0.0.1:0", key, []uint16{svc.port}, nil, server.Options{})
	localTCP := freeTCPPort(t)
	cfg := config.ClientConfig{
		Server:    si.addr,
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		TCP:       []config.Mapping{{LocalPort: localTCP, TargetPort: svc.port}},
	}
	ci := startClient(t, cfg, client.Options{})
	waitListenersBound(t, cfg, ci)

	payload := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	resp := tcpRoundTrip(t, localTCPAddr(localTCP), payload, 10*time.Second)
	want := append([]byte("reply:"), payload...)
	if !bytes.Equal(resp, want) {
		t.Fatalf("half-close response mismatch: got %d bytes, want %d", len(resp), len(want))
	}
	svc.mu.Lock()
	gotReq := append([]byte(nil), svc.lastReq...)
	svc.mu.Unlock()
	if !bytes.Equal(gotReq, payload) {
		t.Fatalf("target received %d bytes, want %d", len(gotReq), len(payload))
	}
}

func TestTCPHalfCloseServerToClient(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x33)
	svc := startTCPGreeting(t)
	si := startServerAt(t, id, "127.0.0.1:0", key, []uint16{svc.port}, nil, server.Options{})
	localTCP := freeTCPPort(t)
	cfg := config.ClientConfig{
		Server:    si.addr,
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		TCP:       []config.Mapping{{LocalPort: localTCP, TargetPort: svc.port}},
	}
	ci := startClient(t, cfg, client.Options{})
	waitListenersBound(t, cfg, ci)

	conn, err := net.DialTimeout("tcp4", localTCPAddr(localTCP), 3*time.Second)
	if err != nil {
		t.Fatalf("dial local tunnel: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	greeting, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read greeting: %v", err)
	}
	if string(greeting) != "greeting" {
		t.Fatalf("greeting = %q, want greeting", greeting)
	}
	// The target half-closed its write side. The client must still be able to
	// send data in the other direction.
	payload := []byte("data after target half-close")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write after target half-close: %v", err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("close write after target half-close: %v", err)
	}
	select {
	case got := <-svc.received:
		if !bytes.Equal(got, payload) {
			t.Fatalf("target received %q, want %q", got, payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("target did not receive client data after its own half-close")
	}
}

func TestTCPUnreachableTargetKeepsTunnelAlive(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x34)
	echo := startTCPEcho(t)
	unreachablePort := freeTCPPort(t)
	si := startServerAt(t, id, "127.0.0.1:0", key, []uint16{echo.port, unreachablePort}, nil, server.Options{
		DialTimeout: 500 * time.Millisecond,
	})
	used := map[uint16]struct{}{echo.port: {}, unreachablePort: {}}
	locals := allocTCPPorts(t, 2, used)
	cfg := config.ClientConfig{
		Server:    si.addr,
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		TCP: []config.Mapping{
			{LocalPort: locals[0], TargetPort: echo.port},
			{LocalPort: locals[1], TargetPort: unreachablePort},
		},
	}
	ci := startClient(t, cfg, client.Options{})
	waitListenersBound(t, cfg, ci)

	conn, err := net.DialTimeout("tcp4", localTCPAddr(locals[1]), 2*time.Second)
	if err != nil {
		t.Fatalf("dial unreachable mapping: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	n, err := conn.Read(buf)
	_ = conn.Close()
	if err == nil || n != 0 {
		t.Fatalf("unreachable target connection returned n=%d err=%v, want closed", n, err)
	}
	if isTimeout(err) {
		t.Fatalf("unreachable target connection hung until timeout: %v", err)
	}

	// The tunnel must remain usable for the other mapping.
	got := tcpRoundTrip(t, localTCPAddr(locals[0]), []byte("still alive"), 3*time.Second)
	if string(got) != "still alive" {
		t.Fatalf("echo after unreachable = %q", got)
	}
	if si.srv.Stats().DialFailures < 1 {
		t.Fatalf("DialFailures = %d, want >= 1", si.srv.Stats().DialFailures)
	}
}

func TestTCPStreamLimitPerTunnel(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x35)
	echo := startTCPEcho(t)
	si := startServerAt(t, id, "127.0.0.1:0", key, []uint16{echo.port}, nil, server.Options{MaxTCPStreams: 1})
	localTCP := freeTCPPort(t)
	cfg := config.ClientConfig{
		Server:    si.addr,
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		TCP:       []config.Mapping{{LocalPort: localTCP, TargetPort: echo.port}},
	}
	ci := startClient(t, cfg, client.Options{})
	waitListenersBound(t, cfg, ci)

	first, err := net.DialTimeout("tcp4", localTCPAddr(localTCP), 3*time.Second)
	if err != nil {
		t.Fatalf("dial first: %v", err)
	}
	defer first.Close()
	_ = first.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := first.Write([]byte("first")); err != nil {
		t.Fatalf("write first: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(first, buf); err != nil || string(buf) != "first" {
		t.Fatalf("read first echo = %q, %v", buf, err)
	}

	second, err := net.DialTimeout("tcp4", localTCPAddr(localTCP), 3*time.Second)
	if err != nil {
		t.Fatalf("dial second: %v", err)
	}
	_ = second.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = second.Write([]byte("second"))
	_ = second.(*net.TCPConn).CloseWrite()
	resp, err := io.ReadAll(second)
	_ = second.Close()
	if len(resp) != 0 {
		t.Fatalf("second stream should be rejected, got response %q (err=%v)", resp, err)
	}
	deadline := time.Now().Add(time.Second)
	for si.srv.Stats().LimitDrops < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if si.srv.Stats().LimitDrops < 1 {
		t.Fatalf("LimitDrops = %d, want >= 1", si.srv.Stats().LimitDrops)
	}

	// The existing stream continues working.
	if _, err := first.Write([]byte("more")); err != nil {
		t.Fatalf("write first after rejection: %v", err)
	}
	buf = make([]byte, 4)
	if _, err := io.ReadFull(first, buf); err != nil || string(buf) != "more" {
		t.Fatalf("first stream after rejection = %q, %v", buf, err)
	}
}

func TestUDPMultiSourceSessionReuseAndIsolation(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x36)
	udpSvc := startUDPEcho(t)
	si := startServerAt(t, id, "127.0.0.1:0", key, nil, []uint16{udpSvc.port}, server.Options{})
	localUDP := freeUDPPort(t)
	cfg := config.ClientConfig{
		Server:    si.addr,
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		UDP:       []config.Mapping{{LocalPort: localUDP, TargetPort: udpSvc.port}},
	}
	ci := startClient(t, cfg, client.Options{})
	waitListenersBound(t, cfg, ci)
	localAddr := localTCPAddr(localUDP)

	srcA := udpSourceDial(t, localAddr)
	srcB := udpSourceDial(t, localAddr)

	exchange := func(conn *net.UDPConn, payload string) {
		t.Helper()
		resp, err := udpSourceRoundTrip(t, conn, []byte(payload), 3*time.Second)
		if err != nil {
			t.Fatalf("UDP %q: %v", payload, err)
		}
		if string(resp) != payload {
			t.Fatalf("UDP %q response = %q", payload, resp)
		}
	}
	exchange(srcA, "a1")
	srcs := udpSvc.sourceAddrs()
	if len(srcs) != 1 {
		t.Fatalf("target source count = %d, want 1", len(srcs))
	}
	sessionA := srcs[0]

	exchange(srcA, "a2")
	srcs = udpSvc.sourceAddrs()
	if len(srcs) != 2 || srcs[1] != sessionA {
		t.Fatalf("same source should reuse server session socket: %v", srcs)
	}

	exchange(srcB, "b1")
	srcs = udpSvc.sourceAddrs()
	if len(srcs) != 3 {
		t.Fatalf("target source count = %d, want 3", len(srcs))
	}
	sessionB := srcs[2]
	if sessionB == sessionA {
		t.Fatalf("different local sources shared target UDP socket %v", sessionA)
	}

	// Server responses for A's session must only reach A; B's only B.
	exchange(srcA, "a3")
	srcs = udpSvc.sourceAddrs()
	if len(srcs) != 4 || srcs[3] != sessionA {
		t.Fatalf("A's second session socket changed: %v", srcs)
	}
	// B's session remains distinct and functional.
	exchange(srcB, "b2")
	srcs = udpSvc.sourceAddrs()
	if len(srcs) != 5 || srcs[4] != sessionB {
		t.Fatalf("B's session socket changed: %v", srcs)
	}
}

func TestUDPIdleTimeoutRecyclesSessions(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x37)
	udpSvc := startUDPEcho(t)
	const idle = 150 * time.Millisecond
	si := startServerAt(t, id, "127.0.0.1:0", key, nil, []uint16{udpSvc.port}, server.Options{UDPIdleTimeout: idle})
	localUDP := freeUDPPort(t)
	cfg := config.ClientConfig{
		Server:    si.addr,
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		UDP:       []config.Mapping{{LocalPort: localUDP, TargetPort: udpSvc.port}},
	}
	ci := startClient(t, cfg, client.Options{UDPIdleTimeout: idle})
	waitListenersBound(t, cfg, ci)
	src := udpSourceDial(t, localTCPAddr(localUDP))

	resp, err := udpSourceRoundTrip(t, src, []byte("first"), 3*time.Second)
	if err != nil || string(resp) != "first" {
		t.Fatalf("first UDP round trip = %q, %v", resp, err)
	}
	firstSources := udpSvc.sourceAddrs()
	if len(firstSources) != 1 {
		t.Fatalf("target sources after first = %d", len(firstSources))
	}

	time.Sleep(4 * idle)

	resp, err = udpSourceRoundTrip(t, src, []byte("second"), 3*time.Second)
	if err != nil || string(resp) != "second" {
		t.Fatalf("UDP after idle = %q, %v", resp, err)
	}
	secondSources := udpSvc.sourceAddrs()
	if len(secondSources) != 2 {
		t.Fatalf("target sources after idle = %d, want 2", len(secondSources))
	}
	if secondSources[1] == firstSources[0] {
		t.Logf("note: OS reused target source port %v after idle cleanup", firstSources[0])
	}

	// Sending again reuses the newly created session.
	resp, err = udpSourceRoundTrip(t, src, []byte("third"), 3*time.Second)
	if err != nil || string(resp) != "third" {
		t.Fatalf("third UDP round trip = %q, %v", resp, err)
	}
	thirdSources := udpSvc.sourceAddrs()
	if len(thirdSources) != 3 || thirdSources[2] != secondSources[1] {
		t.Fatalf("session after idle was not reused: %v", thirdSources)
	}
}

func TestUDPOversizeDroppedWithoutTruncation(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x38)
	udpSvc := startUDP(t, func(payload []byte) ([]byte, bool) {
		if string(payload) == "BIGRESP" {
			return bytes.Repeat([]byte("R"), 20000), true
		}
		return payload, true
	})
	si := startServerAt(t, id, "127.0.0.1:0", key, nil, []uint16{udpSvc.port}, server.Options{})
	localUDP := freeUDPPort(t)
	cfg := config.ClientConfig{
		Server:    si.addr,
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		UDP:       []config.Mapping{{LocalPort: localUDP, TargetPort: udpSvc.port}},
	}
	ci := startClient(t, cfg, client.Options{})
	waitListenersBound(t, cfg, ci)
	src := udpSourceDial(t, localTCPAddr(localUDP))

	// Client-side oversized local datagram is dropped and counted; target
	// receives neither full nor truncated data.
	huge := bytes.Repeat([]byte("X"), 20000)
	_, err := udpSourceRoundTrip(t, src, huge, 250*time.Millisecond)
	if err == nil || !isTimeout(err) {
		t.Fatalf("oversized outbound UDP round trip error = %v, want timeout/no response", err)
	}
	if ci.cl.Stats().OversizeDrops < 1 {
		t.Fatalf("client OversizeDrops = %d, want >= 1", ci.cl.Stats().OversizeDrops)
	}
	if udpSvc.count.Load() != 0 {
		t.Fatalf("target received %d packets from oversized datagram, want 0", udpSvc.count.Load())
	}

	resp, err := udpSourceRoundTrip(t, src, []byte("small"), 3*time.Second)
	if err != nil || string(resp) != "small" {
		t.Fatalf("small UDP round trip = %q, %v", resp, err)
	}

	// Server-side oversized target response is dropped and counted; client
	// must not receive a truncated response.
	_, err = udpSourceRoundTrip(t, src, []byte("BIGRESP"), 300*time.Millisecond)
	if err == nil || !isTimeout(err) {
		t.Fatalf("oversized server response round trip error = %v, want timeout", err)
	}
	deadline := time.Now().Add(time.Second)
	for si.srv.Stats().OversizeDrops < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if si.srv.Stats().OversizeDrops < 1 {
		t.Fatalf("server OversizeDrops = %d, want >= 1", si.srv.Stats().OversizeDrops)
	}

	resp, err = udpSourceRoundTrip(t, src, []byte("after"), 3*time.Second)
	if err != nil || string(resp) != "after" {
		t.Fatalf("UDP after oversized response = %q, %v", resp, err)
	}
}

func TestUDPClientSessionLimit(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x39)
	udpSvc := startUDPEcho(t)
	si := startServerAt(t, id, "127.0.0.1:0", key, nil, []uint16{udpSvc.port}, server.Options{MaxUDPSessions: 1})
	localUDP := freeUDPPort(t)
	cfg := config.ClientConfig{
		Server:    si.addr,
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		UDP:       []config.Mapping{{LocalPort: localUDP, TargetPort: udpSvc.port}},
	}
	ci := startClient(t, cfg, client.Options{})
	waitListenersBound(t, cfg, ci)
	srcA := udpSourceDial(t, localTCPAddr(localUDP))
	srcB := udpSourceDial(t, localTCPAddr(localUDP))

	resp, err := udpSourceRoundTrip(t, srcA, []byte("a1"), 3*time.Second)
	if err != nil || string(resp) != "a1" {
		t.Fatalf("first source round trip = %q, %v", resp, err)
	}
	_, err = udpSourceRoundTrip(t, srcB, []byte("b1"), 250*time.Millisecond)
	if err == nil || !isTimeout(err) {
		t.Fatalf("second source should be dropped by session limit, err=%v", err)
	}
	deadline := time.Now().Add(time.Second)
	for si.srv.Stats().LimitDrops < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if si.srv.Stats().LimitDrops < 1 {
		t.Fatalf("server LimitDrops = %d, want >= 1", si.srv.Stats().LimitDrops)
	}
	resp, err = udpSourceRoundTrip(t, srcA, []byte("a2"), 3*time.Second)
	if err != nil || string(resp) != "a2" {
		t.Fatalf("first source after second rejected = %q, %v", resp, err)
	}
}

func TestReconnectAfterServerRestartAndPortRelease(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x3A)
	tcpEcho := startTCPEcho(t)
	udpEcho := startUDPEcho(t)
	listenPort := freeUDPPort(t)
	listenAddr := net.JoinHostPort("127.0.0.1", fmt.Sprint(listenPort))
	allowTCP := []uint16{tcpEcho.port}
	allowUDP := []uint16{udpEcho.port}

	si := startServerAt(t, id, listenAddr, key, allowTCP, allowUDP, server.Options{})
	if si.addr != listenAddr {
		t.Fatalf("server bound %s, want %s", si.addr, listenAddr)
	}
	usedTCP := map[uint16]struct{}{tcpEcho.port: {}, udpEcho.port: {}}
	usedUDP := map[uint16]struct{}{tcpEcho.port: {}, udpEcho.port: {}}
	localTCP := allocTCPPorts(t, 1, usedTCP)[0]
	localUDP := allocUDPPorts(t, 1, usedUDP)[0]
	cfg := config.ClientConfig{
		Server:    si.addr,
		Key:       key,
		ServerPin: id.pin,
		Bind:      []string{"127.0.0.1"},
		TCP:       []config.Mapping{{LocalPort: localTCP, TargetPort: tcpEcho.port}},
		UDP:       []config.Mapping{{LocalPort: localUDP, TargetPort: udpEcho.port}},
	}
	ci := startClient(t, cfg, client.Options{})
	waitListenersBound(t, cfg, ci)

	if got := tcpRoundTrip(t, localTCPAddr(localTCP), []byte("before"), 3*time.Second); string(got) != "before" {
		t.Fatalf("TCP before restart = %q", got)
	}
	udpSrc := udpSourceDial(t, localTCPAddr(localUDP))
	if resp, err := udpSourceRoundTrip(t, udpSrc, []byte("u-before"), 3*time.Second); err != nil || string(resp) != "u-before" {
		t.Fatalf("UDP before restart = %q, %v", resp, err)
	}

	// Open a long-lived connection through the tunnel; it must be closed when
	// the tunnel drops.
	live, err := net.DialTimeout("tcp4", localTCPAddr(localTCP), 3*time.Second)
	if err != nil {
		t.Fatalf("dial live connection: %v", err)
	}
	defer live.Close()
	_ = live.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := live.Write([]byte("live")); err != nil {
		t.Fatalf("write live: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(live, buf); err != nil || string(buf) != "live" {
		t.Fatalf("live echo = %q, %v", buf, err)
	}

	// Stop the server; its UDP port must be released.
	si.stop(t)
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(listenPort)})
	if err != nil {
		t.Fatalf("server UDP port was not released after stop: %v", err)
	}
	_ = probe.Close()

	_ = live.SetReadDeadline(time.Now().Add(4 * time.Second))
	n, err := live.Read(buf[:1])
	if err == nil || n != 0 || isTimeout(err) {
		t.Fatalf("long-lived TCP connection after tunnel drop: n=%d err=%v, want closed", n, err)
	}

	// Restart a new server instance on the same address and config.
	si2 := startServerAt(t, id, listenAddr, key, allowTCP, allowUDP, server.Options{})
	deadline := time.Now().Add(9 * time.Second)
	reconnected := false
	for time.Now().Before(deadline) {
		resp, err := tcpExchange(localTCPAddr(localTCP), []byte("after-reconnect"), time.Second)
		if err == nil && string(resp) == "after-reconnect" {
			reconnected = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !reconnected {
		t.Fatal("client did not restore mappings after server restart")
	}
	if resp, err := udpSourceRoundTrip(t, udpSrc, []byte("u-after"), 3*time.Second); err != nil || string(resp) != "u-after" {
		t.Fatalf("UDP after reconnect = %q, %v", resp, err)
	}

	// Stopping the client must close local listeners so their ports can be
	// rebound immediately.
	if err := ci.stop(t); err != nil {
		t.Fatalf("client Run returned error on shutdown: %v", err)
	}
	tcpLn, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(localTCP)})
	if err != nil {
		t.Fatalf("local TCP port was not released after client stop: %v", err)
	}
	_ = tcpLn.Close()
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(localUDP)})
	if err != nil {
		t.Fatalf("local UDP port was not released after client stop: %v", err)
	}
	_ = udpConn.Close()

	si2.stop(t)
	probe, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(listenPort)})
	if err != nil {
		t.Fatalf("server UDP port was not released after second stop: %v", err)
	}
	_ = probe.Close()
}
