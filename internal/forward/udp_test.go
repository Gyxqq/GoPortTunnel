package forward

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"goporttunnel/internal/protocol"
)

type testUDPService struct {
	conn    *net.UDPConn
	port    uint16
	handler func(payload []byte, src netip.AddrPort) ([]byte, bool)
	mu      sync.Mutex
	sources []netip.AddrPort
	once    sync.Once
}

func startTestUDPService(t *testing.T, handler func([]byte, netip.AddrPort) ([]byte, bool)) *testUDPService {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen test UDP service: %v", err)
	}
	svc := &testUDPService{conn: conn, port: uint16(conn.LocalAddr().(*net.UDPAddr).Port), handler: handler}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			svc.mu.Lock()
			svc.sources = append(svc.sources, src)
			svc.mu.Unlock()
			if svc.handler == nil {
				_, _ = conn.WriteToUDPAddrPort(buf[:n], src)
				continue
			}
			resp, send := svc.handler(append([]byte(nil), buf[:n]...), src)
			if send {
				_, _ = conn.WriteToUDPAddrPort(resp, src)
			}
		}
	}()
	t.Cleanup(func() { svc.once.Do(func() { _ = conn.Close() }) })
	return svc
}

func (s *testUDPService) sourceList() []netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]netip.AddrPort(nil), s.sources...)
}

type dropRecorder struct {
	mu    sync.Mutex
	drops []DropReason
	ports []uint16
}

func (d *dropRecorder) record(reason DropReason, port uint16) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.drops = append(d.drops, reason)
	d.ports = append(d.ports, port)
}

func (d *dropRecorder) count(reason DropReason) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, r := range d.drops {
		if r == reason {
			n++
		}
	}
	return n
}

func copySend(ch chan []byte, maxLen int) func([]byte) error {
	return func(d []byte) error {
		if maxLen > 0 && len(d) > maxLen {
			return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(maxLen)}
		}
		cp := append([]byte(nil), d...)
		select {
		case ch <- cp:
		default:
		}
		return nil
	}
}

func recvDatagram(t *testing.T, ch chan []byte, timeout time.Duration) []byte {
	t.Helper()
	select {
	case d := <-ch:
		return d
	case <-time.After(timeout):
		t.Fatalf("timed out after %s waiting for sent datagram", timeout)
		return nil
	}
}

func expectNoDatagram(t *testing.T, ch chan []byte, wait time.Duration) {
	t.Helper()
	select {
	case d := <-ch:
		t.Fatalf("unexpected datagram sent: %x", d)
	case <-time.After(wait):
	}
}

func TestServerUDPSessionForwardingAndIsolation(t *testing.T) {
	target := startTestUDPService(t, func(payload []byte, src netip.AddrPort) ([]byte, bool) {
		return []byte(fmt.Sprintf("%s|%d", payload, src.Port())), true
	})
	sent := make(chan []byte, 32)
	drops := &dropRecorder{}
	mgr := NewServerUDP(copySend(sent, 0), time.Minute, 8, drops.record)
	defer mgr.Close()

	mgr.Handle(target.port, 42, []byte("one"))
	d1 := recvDatagram(t, sent, time.Second)
	port, id, payload, err := protocol.DecodeDatagram(d1)
	if err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if port != target.port || id != 42 {
		t.Fatalf("header port=%d id=%d, want %d/%d", port, id, target.port, 42)
	}
	first := string(payload)
	if first == "" || payload[len(payload)-1] == '|' {
		t.Fatalf("unexpected response payload %q", payload)
	}

	mgr.Handle(target.port, 42, []byte("two"))
	d2 := recvDatagram(t, sent, time.Second)
	_, id2, payload2, err := protocol.DecodeDatagram(d2)
	if err != nil {
		t.Fatalf("decode second response: %v", err)
	}
	if id2 != 42 {
		t.Fatalf("same session changed ID: %d", id2)
	}
	// Same session uses one connected socket, so the target sees one source
	// port and both responses share it.
	srcs := target.sourceList()
	if len(srcs) != 2 || srcs[0] != srcs[1] {
		t.Fatalf("target source addresses for reused session = %v, want one repeated", srcs)
	}
	firstPort := payloadPort(t, payload)
	secondPort := payloadPort(t, payload2)
	if firstPort != secondPort || firstPort != srcs[0].Port() {
		t.Fatalf("reused session saw target ports %d and %d, want %d", firstPort, secondPort, srcs[0].Port())
	}
	if string(payload2) != "two|"+fmt.Sprint(firstPort) {
		t.Fatalf("response 2 = %q", payload2)
	}
	if string(payload) != "one|"+fmt.Sprint(firstPort) {
		t.Fatalf("response 1 = %q", payload)
	}

	// A different session ID on the same tunnel/port gets its own socket.
	mgr.Handle(target.port, 43, []byte("three"))
	d3 := recvDatagram(t, sent, time.Second)
	_, id3, payload3, err := protocol.DecodeDatagram(d3)
	if err != nil || id3 != 43 {
		t.Fatalf("third response id=%d err=%v", id3, err)
	}
	srcs = target.sourceList()
	if len(srcs) != 3 {
		t.Fatalf("target saw %d packets, want 3", len(srcs))
	}
	thirdPort := payloadPort(t, payload3)
	if thirdPort == firstPort {
		t.Fatalf("different session reused target port %d while first still open", thirdPort)
	}
	found := false
	for _, s := range srcs {
		if s.Port() == thirdPort {
			found = true
		}
	}
	if !found || string(payload3) != "three|"+fmt.Sprint(thirdPort) {
		t.Fatalf("response 3 = %q, target sources %v", payload3, srcs)
	}
	if mgr.SessionCount() != 2 {
		t.Fatalf("SessionCount = %d, want 2", mgr.SessionCount())
	}
	if len(drops.drops) != 0 {
		t.Fatalf("unexpected drops: %v", drops.drops)
	}

	mgr.Handle(0, 1, []byte("bad"))
	if drops.count(DropMalformed) != 1 {
		t.Fatalf("port 0 drop count = %d, want 1", drops.count(DropMalformed))
	}
}

func TestServerUDPLimitsOversizeAndClose(t *testing.T) {
	target := startTestUDPService(t, func(payload []byte, src netip.AddrPort) ([]byte, bool) {
		switch string(payload) {
		case "big":
			return make([]byte, 20000), true
		case "silent":
			return nil, false
		default:
			return append([]byte("ok:"), payload...), true
		}
	})
	sent := make(chan []byte, 16)
	drops := &dropRecorder{}
	// Datagrams larger than 512 bytes simulate the QUIC datagram limit.
	mgr := NewServerUDP(copySend(sent, 512), 50*time.Millisecond, 1, drops.record)

	mgr.Handle(target.port, 1, []byte("a"))
	d := recvDatagram(t, sent, time.Second)
	if _, _, payload, err := protocol.DecodeDatagram(d); err != nil || string(payload) != "ok:a" {
		t.Fatalf("first response = %q, %v", payload, err)
	}

	// Second session exceeds MaxUDPSessions=1.
	mgr.Handle(target.port, 2, []byte("b"))
	expectNoDatagram(t, sent, 100*time.Millisecond)
	if drops.count(DropLimit) != 1 {
		t.Fatalf("limit drops = %d, want 1", drops.count(DropLimit))
	}

	// Oversized response is dropped and counted; session remains usable.
	mgr.Handle(target.port, 1, []byte("big"))
	deadline := time.Now().Add(time.Second)
	for drops.count(DropOversize) < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if drops.count(DropOversize) != 1 {
		t.Fatalf("oversize drops = %d, want 1", drops.count(DropOversize))
	}
	expectNoDatagram(t, sent, 50*time.Millisecond)
	mgr.Handle(target.port, 1, []byte("after"))
	d = recvDatagram(t, sent, time.Second)
	if _, id, payload, err := protocol.DecodeDatagram(d); err != nil || id != 1 || string(payload) != "ok:after" {
		t.Fatalf("response after oversize = %q id=%d err=%v", payload, id, err)
	}

	// Idle expiration removes the session.
	deadline = time.Now().Add(time.Second)
	for mgr.SessionCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if mgr.SessionCount() != 0 {
		t.Fatalf("SessionCount after idle = %d, want 0", mgr.SessionCount())
	}
	before := len(target.sourceList())
	mgr.Handle(target.port, 1, []byte("new"))
	d = recvDatagram(t, sent, time.Second)
	if _, _, payload, err := protocol.DecodeDatagram(d); err != nil || string(payload) != "ok:new" {
		t.Fatalf("response after idle = %q, %v", payload, err)
	}
	if len(target.sourceList()) != before+1 || mgr.SessionCount() != 1 {
		t.Fatalf("session was not recreated after idle")
	}

	// Close is idempotent and stops all sessions; later packets are ignored.
	mgr.Close()
	mgr.Close()
	if mgr.SessionCount() != 0 {
		t.Fatalf("SessionCount after Close = %d", mgr.SessionCount())
	}
	mgr.Handle(target.port, 3, []byte("late"))
	expectNoDatagram(t, sent, 80*time.Millisecond)
}

func newLocalUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen local UDP: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func srcAddrPort(conn *net.UDPConn) netip.AddrPort {
	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func makeForwardBuf(payload []byte) []byte {
	buf := make([]byte, protocol.DatagramHeaderLen+len(payload))
	copy(buf[protocol.DatagramHeaderLen:], payload)
	return buf
}

func readLocalUDP(t *testing.T, conn *net.UDPConn, timeout time.Duration) ([]byte, net.Addr, error) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 65535)
	n, addr, err := conn.ReadFromUDP(buf)
	if err != nil {
		return nil, nil, err
	}
	return append([]byte(nil), buf[:n]...), addr, nil
}

func TestClientUDPSessionsAndResponseRouting(t *testing.T) {
	local := newLocalUDP(t)
	srcA := newLocalUDP(t)
	srcB := newLocalUDP(t)
	localPort := uint16(12000)
	targetPort := uint16(9000)

	sent := make(chan []byte, 32)
	drops := &dropRecorder{}
	mgr := NewClientUDP(copySend(sent, 0), time.Minute, 8, drops.record)
	defer mgr.Close()

	if err := mgr.Forward(localPort, targetPort, local, srcAddrPort(srcA), makeForwardBuf([]byte("a1"))); err != nil {
		t.Fatal(err)
	}
	d1 := recvDatagram(t, sent, time.Second)
	port, id1, payload, err := protocol.DecodeDatagram(d1)
	if err != nil || port != targetPort || string(payload) != "a1" || id1 == 0 {
		t.Fatalf("datagram 1: port=%d id=%d payload=%q err=%v", port, id1, payload, err)
	}
	if err := mgr.Forward(localPort, targetPort, local, srcAddrPort(srcA), makeForwardBuf([]byte("a2"))); err != nil {
		t.Fatal(err)
	}
	d2 := recvDatagram(t, sent, time.Second)
	_, id2, _, err := protocol.DecodeDatagram(d2)
	if err != nil || id2 != id1 {
		t.Fatalf("same source/local port got different session: %d vs %d (%v)", id2, id1, err)
	}
	if err := mgr.Forward(localPort, targetPort, local, srcAddrPort(srcB), makeForwardBuf([]byte("b1"))); err != nil {
		t.Fatal(err)
	}
	d3 := recvDatagram(t, sent, time.Second)
	_, idB, payloadB, err := protocol.DecodeDatagram(d3)
	if err != nil || idB == id1 || string(payloadB) != "b1" {
		t.Fatalf("source B datagram: id=%d (A=%d) payload=%q err=%v", idB, id1, payloadB, err)
	}
	// Same source address but different local listening port => new session.
	if err := mgr.Forward(localPort+1, targetPort, local, srcAddrPort(srcA), makeForwardBuf([]byte("a3"))); err != nil {
		t.Fatal(err)
	}
	d4 := recvDatagram(t, sent, time.Second)
	_, idLocal2, payload4, err := protocol.DecodeDatagram(d4)
	if err != nil || idLocal2 == id1 || idLocal2 == idB || string(payload4) != "a3" {
		t.Fatalf("local port 2 datagram: id=%d payload=%q err=%v", idLocal2, payload4, err)
	}
	if mgr.SessionCount() != 3 {
		t.Fatalf("SessionCount = %d, want 3", mgr.SessionCount())
	}

	// Responses route only to the originating local source.
	mgr.HandleResponse(protocol.EncodeDatagram(targetPort, id1, []byte("resp-a")))
	got, from, err := readLocalUDP(t, srcA, time.Second)
	if err != nil || string(got) != "resp-a" {
		t.Fatalf("source A response = %q err=%v", got, err)
	}
	if fromAddr, ok := from.(*net.UDPAddr); !ok || fromAddr.Port != local.LocalAddr().(*net.UDPAddr).Port {
		t.Fatalf("response source = %v, want local listener %v", from, local.LocalAddr())
	}
	if _, _, err := readLocalUDP(t, srcB, 100*time.Millisecond); err == nil || !isTimeoutErr(err) {
		t.Fatalf("source B unexpectedly received a response for A's session (err=%v)", err)
	}

	mgr.HandleResponse(protocol.EncodeDatagram(targetPort, idB, []byte("resp-b")))
	got, _, err = readLocalUDP(t, srcB, time.Second)
	if err != nil || string(got) != "resp-b" {
		t.Fatalf("source B response = %q err=%v", got, err)
	}

	// Wrong target port with a valid session ID is unknown; malformed and
	// unknown responses are counted and not delivered.
	mgr.HandleResponse(protocol.EncodeDatagram(targetPort+1, id1, []byte("wrong-port")))
	mgr.HandleResponse(protocol.EncodeDatagram(targetPort, id1+9999, []byte("unknown-id")))
	mgr.HandleResponse([]byte{protocol.DatagramVersion, protocol.DatagramTypeData})
	if drops.count(DropUnknown) != 2 || drops.count(DropMalformed) != 1 {
		t.Fatalf("drops = %+v unknown=%d malformed=%d", drops.drops, drops.count(DropUnknown), drops.count(DropMalformed))
	}
	if _, _, err := readLocalUDP(t, srcA, 100*time.Millisecond); err == nil || !isTimeoutErr(err) {
		t.Fatalf("unknown response was delivered to source A (err=%v)", err)
	}
}

func TestClientUDPSourceIPAndCrossTunnelSessionIDs(t *testing.T) {
	local := newLocalUDP(t)
	targetPort := uint16(9000)

	// Two separate tunnel UDP managers both start independent session ID
	// sequences at 1, so different tunnels use the same session ID.
	sentA := make(chan []byte, 4)
	sentB := make(chan []byte, 4)
	mgrA := NewClientUDP(copySend(sentA, 0), time.Minute, 8, nil)
	mgrB := NewClientUDP(copySend(sentB, 0), time.Minute, 8, nil)
	defer mgrA.Close()
	defer mgrB.Close()
	realSrc := srcAddrPort(local)
	if err := mgrA.Forward(1234, targetPort, local, realSrc, makeForwardBuf([]byte("tunnel-a"))); err != nil {
		t.Fatal(err)
	}
	if err := mgrB.Forward(1234, targetPort, local, realSrc, makeForwardBuf([]byte("tunnel-b"))); err != nil {
		t.Fatal(err)
	}
	_, idA, payloadA, err := protocol.DecodeDatagram(recvDatagram(t, sentA, time.Second))
	if err != nil {
		t.Fatal(err)
	}
	_, idB, payloadB, err := protocol.DecodeDatagram(recvDatagram(t, sentB, time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if idA != 1 || idB != 1 || idA != idB {
		t.Fatalf("independent tunnel session IDs = %d and %d, want both 1 (same ID across tunnels)", idA, idB)
	}
	if string(payloadA) != "tunnel-a" || string(payloadB) != "tunnel-b" {
		t.Fatalf("payloads = %q / %q", payloadA, payloadB)
	}

	// Same local port and same source port but a different source IP must
	// allocate a separate session.
	sentIP := make(chan []byte, 8)
	mgrIP := NewClientUDP(copySend(sentIP, 0), time.Minute, 8, nil)
	defer mgrIP.Close()
	src1 := netip.MustParseAddrPort("127.0.0.1:5050")
	src2 := netip.MustParseAddrPort("127.0.0.2:5050")
	if err := mgrIP.Forward(1234, targetPort, local, src1, makeForwardBuf([]byte("ip1"))); err != nil {
		t.Fatal(err)
	}
	_, id1, _, err := protocol.DecodeDatagram(recvDatagram(t, sentIP, time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrIP.Forward(1234, targetPort, local, src2, makeForwardBuf([]byte("ip2"))); err != nil {
		t.Fatal(err)
	}
	_, id2, _, err := protocol.DecodeDatagram(recvDatagram(t, sentIP, time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if id1 == id2 {
		t.Fatalf("different source IPs with same port shared session ID %d", id1)
	}
	if mgrIP.SessionCount() != 2 {
		t.Fatalf("SessionCount = %d, want 2 for two source IPs", mgrIP.SessionCount())
	}
}

func payloadPort(t *testing.T, payload []byte) uint16 {
	t.Helper()
	idx := -1
	for i := range payload {
		if payload[i] == '|' {
			idx = i
		}
	}
	if idx < 0 || idx == len(payload)-1 {
		t.Fatalf("payload %q missing port suffix", payload)
	}
	var port int
	if _, err := fmt.Sscanf(string(payload[idx+1:]), "%d", &port); err != nil {
		t.Fatalf("parse port from %q: %v", payload, err)
	}
	return uint16(port)
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func TestClientUDPIdleLimitOversizeAndClose(t *testing.T) {
	local := newLocalUDP(t)
	srcA := newLocalUDP(t)
	srcB := newLocalUDP(t)
	targetPort := uint16(9000)

	// Idle expiration allocates a new session ID for the same source.
	sent := make(chan []byte, 16)
	drops := &dropRecorder{}
	shortIdle := NewClientUDP(copySend(sent, 0), 50*time.Millisecond, 4, drops.record)
	if err := shortIdle.Forward(1234, targetPort, local, srcAddrPort(srcA), makeForwardBuf([]byte("x"))); err != nil {
		t.Fatal(err)
	}
	d := recvDatagram(t, sent, time.Second)
	_, firstID, _, err := protocol.DecodeDatagram(d)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for shortIdle.SessionCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if shortIdle.SessionCount() != 0 {
		t.Fatalf("session did not expire: count=%d", shortIdle.SessionCount())
	}
	if err := shortIdle.Forward(1234, targetPort, local, srcAddrPort(srcA), makeForwardBuf([]byte("y"))); err != nil {
		t.Fatal(err)
	}
	_, secondID, _, err := protocol.DecodeDatagram(recvDatagram(t, sent, time.Second))
	if err != nil || secondID == firstID {
		t.Fatalf("session ID after idle = %d, want different from %d (err=%v)", secondID, firstID, err)
	}
	// Response for the expired ID is dropped; new ID routes.
	shortIdle.HandleResponse(protocol.EncodeDatagram(targetPort, firstID, []byte("old")))
	if drops.count(DropUnknown) != 1 {
		t.Fatalf("unknown drops = %d, want 1", drops.count(DropUnknown))
	}
	shortIdle.HandleResponse(protocol.EncodeDatagram(targetPort, secondID, []byte("new")))
	got, _, err := readLocalUDP(t, srcA, time.Second)
	if err != nil || string(got) != "new" {
		t.Fatalf("response with new session = %q err=%v", got, err)
	}
	shortIdle.Close()

	// Session limit drops new sources but keeps existing sessions.
	sent = make(chan []byte, 16)
	drops = &dropRecorder{}
	limited := NewClientUDP(copySend(sent, 0), time.Minute, 1, drops.record)
	defer limited.Close()
	if err := limited.Forward(1234, targetPort, local, srcAddrPort(srcA), makeForwardBuf([]byte("a"))); err != nil {
		t.Fatal(err)
	}
	recvDatagram(t, sent, time.Second)
	if err := limited.Forward(1234, targetPort, local, srcAddrPort(srcB), makeForwardBuf([]byte("b"))); err != nil {
		t.Fatal(err)
	}
	expectNoDatagram(t, sent, 80*time.Millisecond)
	if drops.count(DropLimit) != 1 {
		t.Fatalf("limit drops = %d, want 1", drops.count(DropLimit))
	}
	if err := limited.Forward(1234, targetPort, local, srcAddrPort(srcA), makeForwardBuf([]byte("a2"))); err != nil {
		t.Fatal(err)
	}
	recvDatagram(t, sent, time.Second)

	// Oversized outbound datagram is dropped and counted.
	sent = make(chan []byte, 16)
	drops = &dropRecorder{}
	tiny := NewClientUDP(copySend(sent, 64), time.Minute, 4, drops.record)
	if err := tiny.Forward(1234, targetPort, local, srcAddrPort(srcA), makeForwardBuf(make([]byte, 100))); err != nil {
		t.Fatal(err)
	}
	if drops.count(DropOversize) != 1 {
		t.Fatalf("oversize drops = %d, want 1", drops.count(DropOversize))
	}
	expectNoDatagram(t, sent, 80*time.Millisecond)
	// A later small packet can still use the session.
	if err := tiny.Forward(1234, targetPort, local, srcAddrPort(srcA), makeForwardBuf([]byte("ok"))); err != nil {
		t.Fatal(err)
	}
	recvDatagram(t, sent, time.Second)
	tiny.Close()

	// Target port mismatch for an existing session key is rejected.
	conflict := NewClientUDP(copySend(sent, 0), time.Minute, 4, drops.record)
	if err := conflict.Forward(1234, targetPort, local, srcAddrPort(srcA), makeForwardBuf([]byte("ok"))); err != nil {
		t.Fatal(err)
	}
	recvDatagram(t, sent, time.Second)
	if err := conflict.Forward(1234, targetPort+1, local, srcAddrPort(srcA), makeForwardBuf([]byte("bad"))); err != nil {
		t.Fatal(err)
	}
	if drops.count(DropMalformed) != 1 {
		t.Fatalf("target-port mismatch drops = %d, want 1", drops.count(DropMalformed))
	}
	conflict.Close()

	// Closed managers ignore new packets and responses.
	if err := conflict.Forward(1234, targetPort, local, srcAddrPort(srcA), makeForwardBuf([]byte("late"))); err != nil {
		t.Fatal(err)
	}
	expectNoDatagram(t, sent, 80*time.Millisecond)
}
