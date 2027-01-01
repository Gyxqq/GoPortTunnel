// Package app wires command-line parsing, configuration location, server
// initialization, signal handling, and the tunnel runtimes.
package app

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"goporttunnel/internal/auth"
	"goporttunnel/internal/client"
	"goporttunnel/internal/config"
	"goporttunnel/internal/server"
)

// InitResult describes the files and fingerprint produced by server init.
type InitResult struct {
	ConfigPath string
	CertPath   string
	KeyPath    string
	Pin        auth.Pin
}

// InitServerFiles generates a shared key, self-signed certificate, private
// key, and server.toml at configPath (certificate and key are written next to
// the config file under fixed names). It refuses to overwrite any existing
// file and cleans up partially created files on error.
func InitServerFiles(configPath string, now time.Time) (InitResult, error) {
	var res InitResult
	configPath = filepath.Clean(configPath)
	dir := filepath.Dir(configPath)
	info, err := os.Stat(dir)
	if err != nil {
		return res, fmt.Errorf("server initialization directory %s: %w", dir, err)
	}
	if !info.IsDir() {
		return res, fmt.Errorf("server initialization path %s is not a directory", dir)
	}
	res.ConfigPath = configPath
	res.CertPath = filepath.Join(dir, config.ServerCertFile)
	res.KeyPath = filepath.Join(dir, config.ServerKeyFile)

	targets := []string{res.ConfigPath, res.CertPath, res.KeyPath}
	for _, path := range targets {
		if _, err := os.Lstat(path); err == nil {
			return res, fmt.Errorf("refusing to overwrite existing file: %s", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return res, fmt.Errorf("check existing file %s: %w", path, err)
		}
	}

	var key auth.Key
	if _, err := rand.Read(key[:]); err != nil {
		return res, fmt.Errorf("generate shared key: %w", err)
	}
	certPEM, keyPEM, pin, err := auth.GenerateServerIdentity(now)
	if err != nil {
		return res, err
	}
	res.Pin = pin
	configData := fmt.Sprintf(
		"# GoPortTunnel server configuration\n"+
			"# Empty allow lists deny all ports for that protocol.\n"+
			"listen = \"0.0.0.0:7000\"\n"+
			"key = %q\n"+
			"allow_tcp = []\n"+
			"allow_udp = []\n",
		key.Encode(),
	)

	var created []string
	cleanup := func() {
		for _, path := range created {
			_ = os.Remove(path)
		}
	}
	writeOne := func(path string, data []byte, perm fs.FileMode) error {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err != nil {
			return fmt.Errorf("create %s: %w", path, err)
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return fmt.Errorf("write %s: %w", path, err)
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(path)
			return fmt.Errorf("close %s: %w", path, err)
		}
		created = append(created, path)
		return nil
	}
	if err := writeOne(res.ConfigPath, []byte(configData), 0o600); err != nil {
		cleanup()
		return InitResult{}, err
	}
	if err := writeOne(res.CertPath, certPEM, 0o644); err != nil {
		cleanup()
		return InitResult{}, err
	}
	if err := writeOne(res.KeyPath, keyPEM, 0o600); err != nil {
		cleanup()
		return InitResult{}, err
	}
	return res, nil
}

// MainServer runs the tunnel-server command line. It returns the process exit
// code.
func MainServer(args []string, stdout, stderr io.Writer) int {
	configPath, initMode, help, err := parseCLI(args, config.ServerFileName, true)
	if err != nil {
		fmt.Fprintf(stderr, "tunnel-server: %v\n", err)
		fmt.Fprint(stderr, serverUsage)
		return 2
	}
	if help {
		fmt.Fprint(stdout, serverUsage)
		return 0
	}
	if initMode {
		res, err := InitServerFiles(configPath, time.Now())
		if err != nil {
			fmt.Fprintf(stderr, "tunnel-server: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "server initialized")
		fmt.Fprintf(stdout, "config: %s\n", res.ConfigPath)
		fmt.Fprintf(stdout, "certificate: %s\n", res.CertPath)
		fmt.Fprintf(stdout, "private key: %s\n", res.KeyPath)
		fmt.Fprintf(stdout, "server_pin = %q\n", res.Pin.String())
		return 0
	}

	logger := log.New(stderr, "tunnel-server: ", log.LstdFlags)
	ctx, stop := signal.NotifyContext(context.Background(), shutdownSignals()...)
	defer stop()
	if err := runServer(ctx, configPath, logger); err != nil {
		fmt.Fprintf(stderr, "tunnel-server: %v\n", err)
		return 1
	}
	return 0
}

// MainClient runs the tunnel-client command line. It returns the process exit
// code.
func MainClient(args []string, stdout, stderr io.Writer) int {
	configPath, _, help, err := parseCLI(args, config.ClientFileName, false)
	if err != nil {
		fmt.Fprintf(stderr, "tunnel-client: %v\n", err)
		fmt.Fprint(stderr, clientUsage)
		return 2
	}
	if help {
		fmt.Fprint(stdout, clientUsage)
		return 0
	}
	logger := log.New(stderr, "tunnel-client: ", log.LstdFlags)
	ctx, stop := signal.NotifyContext(context.Background(), shutdownSignals()...)
	defer stop()
	if err := runClient(ctx, configPath, logger); err != nil {
		fmt.Fprintf(stderr, "tunnel-client: %v\n", err)
		return 1
	}
	return 0
}

const serverUsage = "usage: tunnel-server [-c <config>]\n       tunnel-server init [-c <config>]\n"

const clientUsage = "usage: tunnel-client [-c <config>]\n"

func parseCLI(args []string, defaultFile string, allowInit bool) (configPath string, initMode, help bool, err error) {
	var override string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			help = true
		case arg == "init":
			if !allowInit {
				return "", false, false, errors.New("unexpected argument \"init\"")
			}
			if initMode {
				return "", false, false, errors.New("duplicate \"init\" command")
			}
			initMode = true
		case arg == "-c":
			if i+1 >= len(args) {
				return "", false, false, errors.New("-c requires a configuration path")
			}
			i++
			if args[i] == "" {
				return "", false, false, errors.New("-c requires a non-empty configuration path")
			}
			if override != "" {
				return "", false, false, errors.New("duplicate -c option")
			}
			override = args[i]
		case strings.HasPrefix(arg, "-c="):
			value := strings.TrimPrefix(arg, "-c=")
			if value == "" {
				return "", false, false, errors.New("-c requires a non-empty configuration path")
			}
			if override != "" {
				return "", false, false, errors.New("duplicate -c option")
			}
			override = value
		default:
			return "", false, false, fmt.Errorf("unexpected argument %q", arg)
		}
	}
	if help {
		return "", initMode, true, nil
	}
	if override != "" {
		abs, err := filepath.Abs(override)
		if err != nil {
			return "", false, false, fmt.Errorf("resolve configuration path %q: %w", override, err)
		}
		return filepath.Clean(abs), initMode, false, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", false, false, fmt.Errorf("locate executable for default configuration: %w", err)
	}
	return filepath.Join(filepath.Dir(exe), defaultFile), initMode, false, nil
}

func runServer(ctx context.Context, configPath string, logger *log.Logger) error {
	cfg, err := config.LoadServer(configPath)
	if err != nil {
		return err
	}
	dir := filepath.Dir(configPath)
	certPath := filepath.Join(dir, config.ServerCertFile)
	keyPath := filepath.Join(dir, config.ServerKeyFile)
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("read server certificate %s: %w", certPath, err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("read server private key %s: %w", keyPath, err)
	}
	tlsCfg, err := auth.ServerTLSConfig(certPEM, keyPEM, time.Now())
	if err != nil {
		return fmt.Errorf("server certificate/key %s, %s: %w", certPath, keyPath, err)
	}
	srv, err := server.New(*cfg, tlsCfg, server.Options{Logger: logger})
	if err != nil {
		return err
	}
	ep, err := srv.Listen()
	if err != nil {
		return err
	}
	for _, addr := range ep.Addrs() {
		logger.Printf("listening on %s", addr)
	}
	return ep.Serve(ctx)
}

func runClient(ctx context.Context, configPath string, logger *log.Logger) error {
	cfg, err := config.LoadClient(configPath)
	if err != nil {
		return err
	}
	cl, err := client.New(*cfg, client.Options{Logger: logger})
	if err != nil {
		return err
	}
	return cl.Run(ctx)
}
