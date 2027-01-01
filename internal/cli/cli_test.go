package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"goporttunnel/internal/auth"
	"goporttunnel/internal/config"
)

var (
	repoRoot  string
	serverBin string
	clientBin string
	buildDir  string
)

func TestMain(m *testing.M) {
	var err error
	repoRoot, err = findRepoRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "find repo root:", err)
		os.Exit(1)
	}
	buildDir, err = os.MkdirTemp("", "vtunnel-cli-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "create build temp dir:", err)
		os.Exit(1)
	}
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	serverBin = filepath.Join(buildDir, "tunnel-server"+ext)
	clientBin = filepath.Join(buildDir, "tunnel-client"+ext)
	for _, b := range []struct {
		out string
		pkg string
	}{
		{serverBin, "./cmd/server"},
		{clientBin, "./cmd/client"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", b.out, b.pkg)
		cmd.Dir = repoRoot
		output, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			fmt.Fprintf(os.Stderr, "build %s: %v\n%s\n", b.pkg, err, output)
			os.RemoveAll(buildDir)
			os.Exit(1)
		}
	}
	code := m.Run()
	os.RemoveAll(buildDir)
	os.Exit(code)
}

func findRepoRoot() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(wd, "go.mod")); err == nil {
			return wd, nil
		}
		parent := filepath.Dir(wd)
		if parent == wd {
			return "", errors.New("go.mod not found")
		}
		wd = parent
	}
}

func copyFile(t testing.TB, src, dst string, mode os.FileMode) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	if err := os.WriteFile(dst, data, mode); err != nil {
		t.Fatalf("write %s: %v", dst, err)
	}
}

func copyBinary(t testing.TB, src, dir string) string {
	t.Helper()
	dst := filepath.Join(dir, filepath.Base(src))
	copyFile(t, src, dst, 0o755)
	return dst
}

func runCmd(t testing.TB, dir, bin string, args []string, timeout time.Duration) (stdout, stderr string, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	if ctx.Err() != nil {
		return outBuf.String(), errBuf.String(), fmt.Errorf("command timed out after %s: %w", timeout, ctx.Err())
	}
	return outBuf.String(), errBuf.String(), err
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type bgProc struct {
	cmd      *exec.Cmd
	stdout   *syncBuffer
	stderr   *syncBuffer
	waitCh   chan error
	stopOnce sync.Once
	waitErr  error
	exited   bool
}

func startProc(t testing.TB, dir, bin string, args []string) *bgProc {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	p := &bgProc{cmd: cmd, stdout: &syncBuffer{}, stderr: &syncBuffer{}, waitCh: make(chan error, 1)}
	cmd.Stdout = p.stdout
	cmd.Stderr = p.stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", bin, err)
	}
	go func() { p.waitCh <- cmd.Wait() }()
	t.Cleanup(func() { p.stop(t) })
	return p
}

func (p *bgProc) waitFor(d time.Duration) bool {
	if p.exited {
		return true
	}
	select {
	case err := <-p.waitCh:
		p.waitErr = err
		p.exited = true
		return true
	case <-time.After(d):
		return false
	}
}

func (p *bgProc) stop(t testing.TB) {
	t.Helper()
	p.stopOnce.Do(func() {
		graceful := false
		if runtime.GOOS != "windows" {
			if err := p.cmd.Process.Signal(os.Interrupt); err == nil {
				if p.waitFor(5 * time.Second) {
					graceful = true
				}
			}
		}
		if !graceful && !p.exited {
			_ = p.cmd.Process.Kill()
			if !p.waitFor(5 * time.Second) {
				t.Errorf("process %s did not exit after kill", p.cmd.Path)
			}
		}
	})
}

func (p *bgProc) stopGraceful(t testing.TB) {
	t.Helper()
	p.stop(t)
	if runtime.GOOS != "windows" {
		if p.waitErr != nil {
			t.Errorf("process %s did not exit cleanly on interrupt: %v\nstderr:\n%s", p.cmd.Path, p.waitErr, p.stderr.String())
		}
	}
}

// simple echo services for CLI tests
type cliTCPService struct {
	ln      *net.TCPListener
	port    uint16
	accepts syncAtomicInt
	once    sync.Once
}

type syncAtomicInt struct {
	mu sync.Mutex
	n  int64
}

func (a *syncAtomicInt) add(delta int64) {
	a.mu.Lock()
	a.n += delta
	a.mu.Unlock()
}

func (a *syncAtomicInt) load() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.n
}

func startCLITCPEcho(t testing.TB) *cliTCPService {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen TCP echo: %v", err)
	}
	svc := &cliTCPService{ln: ln, port: uint16(ln.Addr().(*net.TCPAddr).Port)}
	go func() {
		for {
			conn, err := ln.AcceptTCP()
			if err != nil {
				return
			}
			svc.accepts.add(1)
			go func(c *net.TCPConn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	t.Cleanup(func() { svc.once.Do(func() { _ = ln.Close() }) })
	return svc
}

type cliUDPService struct {
	conn  *net.UDPConn
	port  uint16
	count syncAtomicInt
	once  sync.Once
}

func startCLIUDPEcho(t testing.TB) *cliUDPService {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen UDP echo: %v", err)
	}
	svc := &cliUDPService{conn: conn, port: uint16(conn.LocalAddr().(*net.UDPAddr).Port)}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			svc.count.add(1)
			_, _ = conn.WriteToUDPAddrPort(buf[:n], src)
		}
	}()
	t.Cleanup(func() { svc.once.Do(func() { _ = conn.Close() }) })
	return svc
}

func freeTCPPortCLI(t testing.TB) uint16 {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("reserve TCP port: %v", err)
	}
	p := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	return p
}

func freeUDPPortCLI(t testing.TB) uint16 {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("reserve UDP port: %v", err)
	}
	p := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	_ = conn.Close()
	return p
}

func localAddrCLI(port uint16) string {
	return net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
}

func tcpExchangeCLI(addr string, payload []byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("tcp4", addr, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		return nil, err
	}
	return io.ReadAll(conn)
}

func waitTCPEchoCLI(t testing.TB, addr string, payload string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := tcpExchangeCLI(addr, []byte(payload), time.Second)
		if err == nil && string(resp) == payload {
			return
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("response = %q", resp)
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("TCP echo via %s not ready within %s: %v", addr, timeout, lastErr)
}

func udpOneShotCLI(addr string, payload []byte, timeout time.Duration) ([]byte, error) {
	raddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), buf[:n]...), nil
}

func waitUDPPortBoundCLI(t testing.TB, addr string, timeout time.Duration) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("bad address %q: %v", addr, err)
	}
	ip := net.ParseIP(host)
	port := 0
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		t.Fatalf("bad port in %q: %v", addr, err)
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: port})
		if err != nil {
			return
		}
		_ = conn.Close()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("UDP port %s was not bound within %s", addr, timeout)
}

func waitPortBindableCLI(t testing.TB, network, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var err error
		if network == "tcp4" {
			ln, e := net.Listen("tcp4", addr)
			err = e
			if e == nil {
				_ = ln.Close()
			}
		} else {
			conn, e := net.ListenPacket("udp4", addr)
			err = e
			if e == nil {
				_ = conn.Close()
			}
		}
		if err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s port %s was not released within %s", network, addr, timeout)
}

func serverConfigText(listen, key string, allowTCP, allowUDP []uint16) string {
	var tcp, udp []string
	for _, p := range allowTCP {
		tcp = append(tcp, fmt.Sprint(p))
	}
	for _, p := range allowUDP {
		udp = append(udp, fmt.Sprint(p))
	}
	return fmt.Sprintf("listen = %q\nkey = %q\nallow_tcp = [%s]\nallow_udp = [%s]\n",
		listen, key, strings.Join(tcp, ", "), strings.Join(udp, ", "))
}

func clientConfigText(server, key, pin string, bind string, tcp, udp [][2]uint16) string {
	var tcpEntries, udpEntries []string
	for _, m := range tcp {
		tcpEntries = append(tcpEntries, fmt.Sprintf("%q", fmt.Sprintf("%d:%d", m[0], m[1])))
	}
	for _, m := range udp {
		udpEntries = append(udpEntries, fmt.Sprintf("%q", fmt.Sprintf("%d:%d", m[0], m[1])))
	}
	return fmt.Sprintf("server = %q\nkey = %q\nserver_pin = %q\nbind = %q\ntcp = [%s]\nudp = [%s]\n",
		server, key, pin, bind, strings.Join(tcpEntries, ", "), strings.Join(udpEntries, ", "))
}

func readKeyFromServerConfig(t testing.TB, path string) (string, []string) {
	t.Helper()
	cfg, err := config.LoadServer(path)
	if err != nil {
		t.Fatalf("load generated server config: %v", err)
	}
	return cfg.Key.Encode(), cfg.Listen
}

func TestCLIDefaultConfigLocationAndTunnel(t *testing.T) {
	tcpEcho := startCLITCPEcho(t)
	udpEcho := startCLIUDPEcho(t)
	base := t.TempDir()
	srvDir := filepath.Join(base, "srvbin")
	cliDir := filepath.Join(base, "clibin")
	workInit := filepath.Join(base, "work-init")
	workServer := filepath.Join(base, "work-server")
	workClient := filepath.Join(base, "work-client")
	for _, d := range []string{srvDir, cliDir, workInit, workServer, workClient} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	srvExe := copyBinary(t, serverBin, srvDir)
	cliExe := copyBinary(t, clientBin, cliDir)

	// init runs from a different working directory and writes next to the
	// executable (program directory), not to the working directory.
	stdout, stderr, err := runCmd(t, workInit, srvExe, []string{"init"}, 10*time.Second)
	if err != nil {
		t.Fatalf("init failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	if stderr != "" {
		t.Fatalf("init wrote stderr: %q", stderr)
	}
	entries, err := os.ReadDir(workInit)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("init wrote files into working directory %s: %v", workInit, entries)
	}
	pinRe := regexp.MustCompile(`server_pin = "([0-9a-f]{64})"`)
	m := pinRe.FindStringSubmatch(stdout)
	if m == nil {
		t.Fatalf("init output missing 64-hex fingerprint:\n%s", stdout)
	}
	pin := m[1]
	cfgPath := filepath.Join(srvDir, config.ServerFileName)
	certPath := filepath.Join(srvDir, config.ServerCertFile)
	keyPath := filepath.Join(srvDir, config.ServerKeyFile)
	for _, path := range []string{cfgPath, certPath, keyPath} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("init did not create %s: %v", path, err)
		}
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{cfgPath, keyPath} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Fatalf("%s permission = %04o, want 0600", path, perm)
			}
		}
	}
	// Fingerprint output matches the certificate file.
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	filePin, err := auth.FingerprintPEM(certPEM)
	if err != nil || filePin.String() != pin {
		t.Fatalf("certificate fingerprint = %s, %v; init output = %s", filePin, err, pin)
	}
	keyB64, _ := readKeyFromServerConfig(t, cfgPath)

	// Rewrite server.toml to use temporary ports and the echo services.
	serverPort := freeUDPPortCLI(t)
	serverAddr := localAddrCLI(serverPort)
	if err := os.WriteFile(cfgPath, []byte(serverConfigText(serverAddr, keyB64, []uint16{tcpEcho.port}, []uint16{udpEcho.port})), 0o600); err != nil {
		t.Fatal(err)
	}
	localTCP := freeTCPPortCLI(t)
	localUDP := freeUDPPortCLI(t)
	clientCfgPath := filepath.Join(cliDir, config.ClientFileName)
	clientText := clientConfigText(serverAddr, keyB64, pin, "127.0.0.1",
		[][2]uint16{{localTCP, tcpEcho.port}}, [][2]uint16{{localUDP, udpEcho.port}})
	if err := os.WriteFile(clientCfgPath, []byte(clientText), 0o600); err != nil {
		t.Fatal(err)
	}

	// Start both binaries from unrelated working directories with no
	// arguments: they must locate server.toml/client.toml next to themselves.
	srvProc := startProc(t, workServer, srvExe, nil)
	waitUDPPortBoundCLI(t, serverAddr, 5*time.Second)
	cliProc := startProc(t, workClient, cliExe, nil)

	if resp, err := tcpExchangeCLI(localAddrCLI(localTCP), []byte("cli tcp"), 5*time.Second); err == nil && string(resp) == "cli tcp" {
		// ready on first try
	} else {
		waitTCPEchoCLI(t, localAddrCLI(localTCP), "cli tcp", 8*time.Second)
	}
	if resp, err := udpOneShotCLI(localAddrCLI(localUDP), []byte("cli udp"), 5*time.Second); err != nil || string(resp) != "cli udp" {
		t.Fatalf("UDP via CLI tunnel = %q, %v", resp, err)
	}
	if entries, err := os.ReadDir(workServer); err != nil || len(entries) != 0 {
		t.Fatalf("server process wrote to working directory %s: %v, %v", workServer, entries, err)
	}
	if entries, err := os.ReadDir(workClient); err != nil || len(entries) != 0 {
		t.Fatalf("client process wrote to working directory %s: %v, %v", workClient, entries, err)
	}

	cliProc.stopGraceful(t)
	srvProc.stopGraceful(t)
	for name, p := range map[string]*bgProc{"client": cliProc, "server": srvProc} {
		logs := p.stdout.String() + p.stderr.String()
		if strings.Contains(logs, keyB64) {
			t.Fatalf("%s logs leaked key:\n%s", name, logs)
		}
	}
	waitPortBindableCLI(t, "tcp4", localAddrCLI(localTCP), 5*time.Second)
	waitPortBindableCLI(t, "udp4", localAddrCLI(localUDP), 5*time.Second)
	waitPortBindableCLI(t, "udp4", serverAddr, 5*time.Second)

	// Duplicate init refuses to overwrite.
	beforeCfg, _ := os.ReadFile(cfgPath)
	beforeCert, _ := os.ReadFile(certPath)
	beforeKey, _ := os.ReadFile(keyPath)
	_, dupErr, err := runCmd(t, workInit, srvExe, []string{"init"}, 10*time.Second)
	if err == nil {
		t.Fatal("duplicate init succeeded")
	}
	if !strings.Contains(dupErr, "refusing to overwrite") || !strings.Contains(dupErr, cfgPath) {
		t.Fatalf("duplicate init stderr = %q, want refusal with %s", dupErr, cfgPath)
	}
	afterCfg, _ := os.ReadFile(cfgPath)
	afterCert, _ := os.ReadFile(certPath)
	afterKey, _ := os.ReadFile(keyPath)
	if !bytes.Equal(beforeCfg, afterCfg) || !bytes.Equal(beforeCert, afterCert) || !bytes.Equal(beforeKey, afterKey) {
		t.Fatal("duplicate init modified existing files")
	}

	// Missing default config files produce explicit path errors and never
	// silently fall back to another directory or default key.
	noSrvDir := filepath.Join(base, "nosrvbin")
	noCliDir := filepath.Join(base, "noclibin")
	if err := os.MkdirAll(noSrvDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(noCliDir, 0o755); err != nil {
		t.Fatal(err)
	}
	noSrvExe := copyBinary(t, serverBin, noSrvDir)
	noCliExe := copyBinary(t, clientBin, noCliDir)
	_, serr, err := runCmd(t, workInit, noSrvExe, nil, 5*time.Second)
	if err == nil || !strings.Contains(serr, filepath.Join(noSrvDir, config.ServerFileName)) {
		t.Fatalf("missing default server config: err=%v stderr=%q", err, serr)
	}
	_, cerr, err := runCmd(t, workInit, noCliExe, nil, 5*time.Second)
	if err == nil || !strings.Contains(cerr, filepath.Join(noCliDir, config.ClientFileName)) {
		t.Fatalf("missing default client config: err=%v stderr=%q", err, cerr)
	}
}

func TestCLIRelativeConfigOverride(t *testing.T) {
	tcpEcho := startCLITCPEcho(t)
	udpEcho := startCLIUDPEcho(t)
	base := t.TempDir()
	srvBinDir := filepath.Join(base, "srvbin")
	cliBinDir := filepath.Join(base, "clibin")
	altSrvDir := filepath.Join(base, "alt-server")
	altCliDir := filepath.Join(base, "alt-client")
	initWork := filepath.Join(base, "init-work")
	srvWork := filepath.Join(base, "srv-work")
	cliWork := filepath.Join(base, "cli-work")
	for _, d := range []string{srvBinDir, cliBinDir, altSrvDir, altCliDir, initWork, srvWork, cliWork} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	srvExe := copyBinary(t, serverBin, srvBinDir)
	cliExe := copyBinary(t, clientBin, cliBinDir)

	altSrvCfgPath := filepath.Join(altSrvDir, "custom-server.toml")
	stdout, stderr, err := runCmd(t, initWork, srvExe, []string{"init", "-c", altSrvCfgPath}, 10*time.Second)
	if err != nil {
		t.Fatalf("init -c failed: %v\nstdout:%s\nstderr:%s", err, stdout, stderr)
	}
	m := regexp.MustCompile(`server_pin = "([0-9a-f]{64})"`).FindStringSubmatch(stdout)
	if m == nil {
		t.Fatalf("init -c output missing pin:\n%s", stdout)
	}
	pin := m[1]
	for _, name := range []string{"custom-server.toml", config.ServerCertFile, config.ServerKeyFile} {
		if _, err := os.Stat(filepath.Join(altSrvDir, name)); err != nil {
			t.Fatalf("init -c did not write %s next to config: %v", name, err)
		}
	}
	keyB64, _ := readKeyFromServerConfig(t, altSrvCfgPath)
	serverPort := freeUDPPortCLI(t)
	serverAddr := localAddrCLI(serverPort)
	if err := os.WriteFile(altSrvCfgPath, []byte(serverConfigText(serverAddr, keyB64, []uint16{tcpEcho.port}, []uint16{udpEcho.port})), 0o600); err != nil {
		t.Fatal(err)
	}
	localTCP := freeTCPPortCLI(t)
	localUDP := freeUDPPortCLI(t)
	altCliCfgPath := filepath.Join(altCliDir, "custom-client.toml")
	cliText := clientConfigText(serverAddr, keyB64, pin, "127.0.0.1",
		[][2]uint16{{localTCP, tcpEcho.port}}, [][2]uint16{{localUDP, udpEcho.port}})
	if err := os.WriteFile(altCliCfgPath, []byte(cliText), 0o600); err != nil {
		t.Fatal(err)
	}

	relServerCfg, err := filepath.Rel(srvWork, altSrvCfgPath)
	if err != nil || filepath.IsAbs(relServerCfg) {
		t.Fatalf("relative server config path = %q, %v", relServerCfg, err)
	}
	relClientCfg, err := filepath.Rel(cliWork, altCliCfgPath)
	if err != nil || filepath.IsAbs(relClientCfg) {
		t.Fatalf("relative client config path = %q, %v", relClientCfg, err)
	}

	srvProc := startProc(t, srvWork, srvExe, []string{"-c", relServerCfg})
	waitUDPPortBoundCLI(t, serverAddr, 5*time.Second)
	cliProc := startProc(t, cliWork, cliExe, []string{"-c", relClientCfg})
	waitTCPEchoCLI(t, localAddrCLI(localTCP), "override tcp", 8*time.Second)
	if resp, err := udpOneShotCLI(localAddrCLI(localUDP), []byte("override udp"), 5*time.Second); err != nil || string(resp) != "override udp" {
		t.Fatalf("UDP via -c override tunnel = %q, %v", resp, err)
	}
	cliProc.stopGraceful(t)
	srvProc.stopGraceful(t)
	waitPortBindableCLI(t, "udp4", serverAddr, 5*time.Second)
}

func TestCLIConfigErrorsPortConflictAndBindFailure(t *testing.T) {
	tcpEcho := startCLITCPEcho(t)
	udpEcho := startCLIUDPEcho(t)
	base := t.TempDir()
	srvDir := filepath.Join(base, "srv")
	cliDir := filepath.Join(base, "cli")
	noCfgDir := filepath.Join(base, "nocfg")
	otherWork := filepath.Join(base, "work")
	for _, d := range []string{srvDir, cliDir, noCfgDir, otherWork} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	srvExe := copyBinary(t, serverBin, srvDir)
	cliExe := copyBinary(t, clientBin, cliDir)

	certPEM, keyPEM, _, err := auth.GenerateServerIdentity(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rawKey := make([]byte, auth.KeyLen)
	for i := range rawKey {
		rawKey[i] = byte(i*13 + 7)
	}
	keyB64 := base64.StdEncoding.EncodeToString(rawKey)
	pin, err := auth.FingerprintPEM(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	serverPort := freeUDPPortCLI(t)
	serverAddr := localAddrCLI(serverPort)
	cfgPath := filepath.Join(srvDir, config.ServerFileName)
	if err := os.WriteFile(cfgPath, []byte(serverConfigText(serverAddr, keyB64, []uint16{tcpEcho.port}, []uint16{udpEcho.port})), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srvDir, config.ServerCertFile), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srvDir, config.ServerKeyFile), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	srvProc := startProc(t, otherWork, srvExe, nil)
	waitUDPPortBoundCLI(t, serverAddr, 5*time.Second)

	// Server port conflict: a second server with the same config fails clearly
	// and the first keeps running.
	_, dupStdErr, err := runCmd(t, otherWork, srvExe, nil, 5*time.Second)
	if err == nil {
		t.Fatal("second server on same UDP port unexpectedly succeeded")
	}
	if !strings.Contains(dupStdErr, serverAddr) || !strings.Contains(strings.ToLower(dupStdErr), "listen") {
		t.Fatalf("server port conflict stderr = %q, want listen error with %s", dupStdErr, serverAddr)
	}
	// Still alive and bound.
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(serverPort)})
	if err == nil {
		_ = probe.Close()
		t.Fatal("first server is no longer bound after port-conflict attempt")
	}

	// Client local bind failure: TCP mapping opens first, UDP mapping conflicts.
	// The TCP listener must be closed again and the error must be explicit.
	conflictConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	conflictPort := uint16(conflictConn.LocalAddr().(*net.UDPAddr).Port)
	t.Cleanup(func() { _ = conflictConn.Close() })
	localTCP := freeTCPPortCLI(t)
	clientText := clientConfigText(serverAddr, keyB64, pin.String(), "127.0.0.1",
		[][2]uint16{{localTCP, tcpEcho.port}}, [][2]uint16{{conflictPort, udpEcho.port}})
	if err := os.WriteFile(filepath.Join(cliDir, config.ClientFileName), []byte(clientText), 0o600); err != nil {
		t.Fatal(err)
	}
	_, bindErr, err := runCmd(t, otherWork, cliExe, nil, 5*time.Second)
	if err == nil {
		t.Fatal("client bind failure unexpectedly succeeded")
	}
	if !strings.Contains(bindErr, "bind local listeners") || !strings.Contains(bindErr, fmt.Sprint(conflictPort)) {
		t.Fatalf("client bind failure stderr = %q, want bind error naming local port %d", bindErr, conflictPort)
	}
	// Earlier-opened TCP listener was closed.
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(localTCP)})
	if err != nil {
		t.Fatalf("local TCP listener %d leaked after bind failure: %v", localTCP, err)
	}
	_ = ln.Close()
	if tcpEcho.accepts.load() != 0 || udpEcho.count.load() != 0 {
		t.Fatalf("targets were contacted during bind failure: tcp=%d udp=%d", tcpEcho.accepts.load(), udpEcho.count.load())
	}

	srvProc.stopGraceful(t)
	waitPortBindableCLI(t, "udp4", serverAddr, 5*time.Second)

	// Placeholder example configurations are rejected with path and field.
	srvExample := filepath.Join(repoRoot, "examples", "server.toml.example")
	cliExample := filepath.Join(repoRoot, "examples", "client.toml.example")
	_, exErr, err := runCmd(t, otherWork, srvExe, []string{"-c", srvExample}, 5*time.Second)
	if err == nil || !strings.Contains(exErr, srvExample) || !strings.Contains(exErr, "key") {
		t.Fatalf("server example config error: err=%v stderr=%q", err, exErr)
	}
	_, exErr, err = runCmd(t, otherWork, cliExe, []string{"-c", cliExample}, 5*time.Second)
	if err == nil || !strings.Contains(exErr, cliExample) || !strings.Contains(exErr, "key") {
		t.Fatalf("client example config error: err=%v stderr=%q", err, exErr)
	}
}
