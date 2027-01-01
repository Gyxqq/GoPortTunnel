package integration

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"goporttunnel/internal/auth"
	"goporttunnel/internal/client"
	"goporttunnel/internal/config"
	"goporttunnel/internal/protocol"
	"goporttunnel/internal/server"
)

type testIdentity struct {
	certPEM []byte
	keyPEM  []byte
	tlsCfg  *tls.Config
	pin     auth.Pin
}

func newTestIdentity(t testing.TB) *testIdentity {
	t.Helper()
	certPEM, keyPEM, pin, err := auth.GenerateServerIdentity(time.Now())
	if err != nil {
		t.Fatalf("generate test identity: %v", err)
	}
	tlsCfg, err := auth.ServerTLSConfig(certPEM, keyPEM, time.Now())
	if err != nil {
		t.Fatalf("build server TLS config: %v", err)
	}
	return &testIdentity{certPEM: certPEM, keyPEM: keyPEM, tlsCfg: tlsCfg, pin: pin}
}

func testKey(seed byte) auth.Key {
	var k auth.Key
	for i := range len(k) {
		k[i] = seed
	}
	return k
}

type serverInstance struct {
	srv    *server.Server
	ep     *server.Endpoint
	addr   string
	cancel context.CancelFunc
	done   chan struct{}
	runErr error
	once   sync.Once
}

func startServerAt(t testing.TB, id *testIdentity, listen string, key auth.Key, allowTCP, allowUDP []uint16, opts server.Options) *serverInstance {
	t.Helper()
	return startServerConfig(t, id, config.ServerConfig{
		Listen:   []string{listen},
		Key:      key,
		AllowTCP: allowTCP,
		AllowUDP: allowUDP,
	}, opts)
}

func startServerConfig(t testing.TB, id *testIdentity, cfg config.ServerConfig, opts server.Options) *serverInstance {
	t.Helper()
	if opts.Logger == nil {
		opts.Logger = log.New(io.Discard, "", 0)
	}
	srv, err := server.New(cfg, id.tlsCfg, opts)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ep, err := srv.Listen()
	if err != nil {
		t.Fatalf("server Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	si := &serverInstance{
		srv:    srv,
		ep:     ep,
		addr:   ep.Addr().String(),
		cancel: cancel,
		done:   make(chan struct{}),
	}
	go func() {
		si.runErr = ep.Serve(ctx)
		close(si.done)
	}()
	t.Cleanup(func() { si.stop(t) })
	return si
}

func (s *serverInstance) stop(t testing.TB) {
	t.Helper()
	s.once.Do(func() {
		s.cancel()
		select {
		case <-s.done:
			if s.runErr != nil {
				t.Errorf("server Serve returned error: %v", s.runErr)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("server did not stop within 5s")
		}
	})
}

type clientInstance struct {
	cl     *client.Client
	cfg    config.ClientConfig
	cancel context.CancelFunc
	done   chan struct{}
	runErr error
	once   sync.Once
}

func startClient(t testing.TB, cfg config.ClientConfig, opts client.Options) *clientInstance {
	t.Helper()
	if opts.Logger == nil {
		opts.Logger = log.New(io.Discard, "", 0)
	}
	if len(cfg.Bind) == 0 {
		cfg.Bind = []string{"127.0.0.1"}
	}
	cl, err := client.New(cfg, opts)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ci := &clientInstance{cl: cl, cfg: cfg, cancel: cancel, done: make(chan struct{})}
	go func() {
		ci.runErr = cl.Run(ctx)
		close(ci.done)
	}()
	t.Cleanup(func() { ci.stop(t) })
	return ci
}

func (c *clientInstance) stop(t testing.TB) error {
	c.once.Do(func() {
		c.cancel()
		select {
		case <-c.done:
		case <-time.After(5 * time.Second):
			t.Errorf("client did not stop within 5s")
		}
	})
	return c.runErr
}

func (c *clientInstance) waitDone(t testing.TB, timeout time.Duration) error {
	t.Helper()
	select {
	case <-c.done:
		return c.runErr
	case <-time.After(timeout):
		t.Fatalf("client did not exit within %s", timeout)
		return nil
	}
}

func waitListenersBound(t testing.TB, cfg config.ClientConfig, ci *clientInstance) {
	t.Helper()
	binds := cfg.Bind
	if len(binds) == 0 {
		binds = []string{"127.0.0.1"}
	}
	deadline := time.Now().Add(6 * time.Second)
	allBound := func() bool {
		for _, bind := range binds {
			ip := net.ParseIP(bind)
			if ip == nil {
				t.Fatalf("bad bind IP %q", bind)
			}
			network := "tcp6"
			udpNetwork := "udp6"
			if v4 := ip.To4(); v4 != nil {
				ip = v4
				network = "tcp4"
				udpNetwork = "udp4"
			}
			for _, m := range cfg.TCP {
				ln, err := net.ListenTCP(network, &net.TCPAddr{IP: ip, Port: int(m.LocalPort)})
				if err == nil {
					_ = ln.Close()
					return false
				}
			}
			for _, m := range cfg.UDP {
				conn, err := net.ListenUDP(udpNetwork, &net.UDPAddr{IP: ip, Port: int(m.LocalPort)})
				if err == nil {
					_ = conn.Close()
					return false
				}
			}
		}
		return true
	}
	for time.Now().Before(deadline) {
		select {
		case <-ci.done:
			t.Fatalf("client exited before listeners were ready: %v", ci.runErr)
		default:
		}
		if allBound() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("client listeners were not bound within 6s")
}

type tcpEchoService struct {
	ln      *net.TCPListener
	port    uint16
	accepts atomic.Int64
	once    sync.Once
}

func startTCPEcho(t testing.TB) *tcpEchoService {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen TCP echo: %v", err)
	}
	svc := &tcpEchoService{ln: ln, port: uint16(ln.Addr().(*net.TCPAddr).Port)}
	go func() {
		for {
			conn, err := ln.AcceptTCP()
			if err != nil {
				return
			}
			svc.accepts.Add(1)
			go func(c *net.TCPConn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	t.Cleanup(func() { svc.close() })
	return svc
}

func (s *tcpEchoService) close() {
	s.once.Do(func() { _ = s.ln.Close() })
}

// tcpDrainReplyService reads the entire request until EOF, then replies and
// closes. It verifies client->server half-close reaches the target.
type tcpDrainReplyService struct {
	ln      *net.TCPListener
	port    uint16
	accepts atomic.Int64
	mu      sync.Mutex
	lastReq []byte
	once    sync.Once
}

func startTCPDrainReply(t testing.TB) *tcpDrainReplyService {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen TCP drain service: %v", err)
	}
	svc := &tcpDrainReplyService{ln: ln, port: uint16(ln.Addr().(*net.TCPAddr).Port)}
	go func() {
		for {
			conn, err := ln.AcceptTCP()
			if err != nil {
				return
			}
			svc.accepts.Add(1)
			go func(c *net.TCPConn) {
				defer c.Close()
				req, _ := io.ReadAll(c)
				svc.mu.Lock()
				svc.lastReq = append([]byte(nil), req...)
				svc.mu.Unlock()
				_, _ = c.Write(append([]byte("reply:"), req...))
			}(conn)
		}
	}()
	t.Cleanup(func() { svc.close() })
	return svc
}

func (s *tcpDrainReplyService) close() {
	s.once.Do(func() { _ = s.ln.Close() })
}

// tcpGreetingService half-closes its write side after greeting, then reads the
// client's remaining data until EOF.
type tcpGreetingService struct {
	ln       *net.TCPListener
	port     uint16
	accepts  atomic.Int64
	received chan []byte
	once     sync.Once
}

func startTCPGreeting(t testing.TB) *tcpGreetingService {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen TCP greeting service: %v", err)
	}
	svc := &tcpGreetingService{
		ln:       ln,
		port:     uint16(ln.Addr().(*net.TCPAddr).Port),
		received: make(chan []byte, 8),
	}
	go func() {
		for {
			conn, err := ln.AcceptTCP()
			if err != nil {
				return
			}
			svc.accepts.Add(1)
			go func(c *net.TCPConn) {
				defer c.Close()
				_, _ = c.Write([]byte("greeting"))
				_ = c.CloseWrite()
				data, _ := io.ReadAll(c)
				svc.received <- data
			}(conn)
		}
	}()
	t.Cleanup(func() { svc.close() })
	return svc
}

func (s *tcpGreetingService) close() {
	s.once.Do(func() { _ = s.ln.Close() })
}

type udpService struct {
	conn    *net.UDPConn
	port    uint16
	count   atomic.Int64
	mu      sync.Mutex
	sources []netip.AddrPort
	handler func([]byte) ([]byte, bool)
	once    sync.Once
}

func startUDPEcho(t testing.TB) *udpService {
	return startUDP(t, nil)
}

func startUDP(t testing.TB, handler func([]byte) ([]byte, bool)) *udpService {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen UDP service: %v", err)
	}
	svc := &udpService{conn: conn, port: uint16(conn.LocalAddr().(*net.UDPAddr).Port), handler: handler}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			svc.count.Add(1)
			svc.mu.Lock()
			svc.sources = append(svc.sources, src)
			svc.mu.Unlock()
			payload := buf[:n]
			resp := payload
			send := true
			if handler != nil {
				resp, send = handler(append([]byte(nil), payload...))
			}
			if send {
				_, _ = conn.WriteToUDPAddrPort(resp, src)
			}
		}
	}()
	t.Cleanup(func() { svc.close() })
	return svc
}

func (s *udpService) close() {
	s.once.Do(func() { _ = s.conn.Close() })
}

func (s *udpService) sourceAddrs() []netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]netip.AddrPort(nil), s.sources...)
}

func (s *udpService) portInt() int { return int(s.port) }

func startUDPEchoOnPort(t testing.TB, port uint16) *udpService {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return nil
	}
	svc := &udpService{conn: conn, port: port}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			svc.count.Add(1)
			svc.mu.Lock()
			svc.sources = append(svc.sources, src)
			svc.mu.Unlock()
			_, _ = conn.WriteToUDPAddrPort(buf[:n], src)
		}
	}()
	t.Cleanup(func() { svc.close() })
	return svc
}

// startTCPAndUDPOnSamePort finds a port free for both TCP and UDP and
// starts echo services on it.
func startDualEchoSamePort(t testing.TB) (tcpPort uint16, tcpSvc *tcpEchoService, udpSvc *udpService) {
	t.Helper()
	for range 20 {
		ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			continue
		}
		port := uint16(ln.Addr().(*net.TCPAddr).Port)
		udpSvc := startUDPEchoOnPort(t, port)
		if udpSvc == nil {
			_ = ln.Close()
			continue
		}
		svc := &tcpEchoService{ln: ln, port: port}
		go func() {
			for {
				conn, err := ln.AcceptTCP()
				if err != nil {
					return
				}
				svc.accepts.Add(1)
				go func(c *net.TCPConn) {
					defer c.Close()
					_, _ = io.Copy(c, c)
				}(conn)
			}
		}()
		t.Cleanup(func() { svc.close() })
		return port, svc, udpSvc
	}
	t.Fatalf("could not find port free for both TCP and UDP")
	return 0, nil, nil
}

func tcpExchange(localAddr string, payload []byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", localAddr, timeout)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	remaining := payload
	for len(remaining) > 0 {
		n, err := conn.Write(remaining)
		if err != nil {
			return nil, fmt.Errorf("write: %w", err)
		}
		remaining = remaining[n:]
	}
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return nil, errors.New("connection is not TCP")
	}
	if err := tcp.CloseWrite(); err != nil {
		return nil, fmt.Errorf("close write: %w", err)
	}
	resp, err := io.ReadAll(conn)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	return resp, nil
}

func tcpRoundTrip(t testing.TB, localAddr string, payload []byte, timeout time.Duration) []byte {
	t.Helper()
	resp, err := tcpExchange(localAddr, payload, timeout)
	if err != nil {
		t.Fatalf("TCP round trip via %s: %v", localAddr, err)
	}
	return resp
}

func udpSourceDial(t testing.TB, localAddr string) *net.UDPConn {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", localAddr)
	if err != nil {
		t.Fatalf("resolve local UDP %s: %v", localAddr, err)
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		t.Fatalf("dial local UDP %s: %v", localAddr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func udpSourceRoundTrip(t testing.TB, conn *net.UDPConn, payload []byte, timeout time.Duration) ([]byte, error) {
	t.Helper()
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

func localTCPAddr(port uint16) string {
	return net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
}

func rawDial(t testing.TB, addr string, pin auth.Pin) *quic.Conn {
	t.Helper()
	conn, err := rawDialErr(addr, pin)
	if err != nil {
		t.Fatalf("raw QUIC dial %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "test done") })
	return conn
}

func rawDialErr(addr string, pin auth.Pin) (*quic.Conn, error) {
	tlsCfg, _ := auth.ClientTLSConfig(pin)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return quic.DialAddr(ctx, addr, tlsCfg, &quic.Config{
		EnableDatagrams:       true,
		HandshakeIdleTimeout:  5 * time.Second,
		MaxIncomingStreams:    -1,
		MaxIncomingUniStreams: -1,
	})
}

func rawAuthOK(t testing.TB, conn *quic.Conn, key auth.Key) (*quic.Stream, []uint16, []uint16) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open control stream: %v", err)
	}
	if err := protocol.WriteFrame(stream, protocol.FrameAuth, key[:]); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	frame, err := readFrameTimeout(stream, 2*time.Second)
	if err != nil {
		t.Fatalf("read auth response: %v", err)
	}
	if frame.Type != protocol.FrameAuthOK {
		code := protocol.ErrorCode(0)
		if frame.Type == protocol.FrameError {
			code, _ = protocol.DecodeError(frame.Payload)
		}
		t.Fatalf("auth not accepted: type=%d code=%s", frame.Type, code)
	}
	tcp, udp, err := protocol.DecodeAllowLists(frame.Payload)
	if err != nil {
		t.Fatalf("decode allow lists: %v", err)
	}
	return stream, tcp, udp
}

func readFrameTimeout(stream *quic.Stream, timeout time.Duration) (protocol.Frame, error) {
	if err := stream.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return protocol.Frame{}, err
	}
	defer func() { _ = stream.SetReadDeadline(time.Time{}) }()
	return protocol.ReadFrame(stream, protocol.MaxFramePayload)
}

func openTCPRequest(t testing.TB, conn *quic.Conn, port uint16) *quic.Stream {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open data stream: %v", err)
	}
	if err := protocol.WriteFrame(stream, protocol.FrameTCPOpen, protocol.EncodeTCPPort(port)); err != nil {
		t.Fatalf("write TCPOpen: %v", err)
	}
	return stream
}

func readTCPResponse(t testing.TB, stream *quic.Stream) protocol.Frame {
	t.Helper()
	frame, err := readFrameTimeout(stream, 3*time.Second)
	if err != nil {
		t.Fatalf("read stream response: %v", err)
	}
	return frame
}

func expectErrorCode(t testing.TB, stream *quic.Stream, want protocol.ErrorCode) {
	t.Helper()
	frame := readTCPResponse(t, stream)
	if frame.Type != protocol.FrameError {
		t.Fatalf("expected Error frame, got type %d payload %x", frame.Type, frame.Payload)
	}
	got, err := protocol.DecodeError(frame.Payload)
	if err != nil {
		t.Fatalf("decode error frame: %v", err)
	}
	if got != want {
		t.Fatalf("error code = %v, want %v", got, want)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func TestSmokeTCPAndUDP(t *testing.T) {
	id := newTestIdentity(t)
	key := testKey(0x11)
	tcpEcho := startTCPEcho(t)
	udpEcho := startUDPEcho(t)
	si := startServerAt(t, id, "127.0.0.1:0", key, []uint16{tcpEcho.port}, []uint16{udpEcho.port}, server.Options{})
	localTCP := freeTCPPort(t)
	localUDP := freeUDPPort(t)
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

	got := tcpRoundTrip(t, localTCPAddr(localTCP), []byte("hello smoke"), 3*time.Second)
	if string(got) != "hello smoke" {
		t.Fatalf("TCP echo = %q, want %q", got, "hello smoke")
	}
	src := udpSourceDial(t, localTCPAddr(localUDP))
	resp, err := udpSourceRoundTrip(t, src, []byte("udp smoke"), 3*time.Second)
	if err != nil {
		t.Fatalf("UDP round trip: %v", err)
	}
	if string(resp) != "udp smoke" {
		t.Fatalf("UDP echo = %q, want %q", resp, "udp smoke")
	}
}

func freeTCPPort(t testing.TB) uint16 {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("reserve free TCP port: %v", err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	return port
}

func freeUDPPort(t testing.TB) uint16 {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("reserve free UDP port: %v", err)
	}
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	_ = conn.Close()
	return port
}
