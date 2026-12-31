// Command releasepack packages GoPortTunnel release archives with explicit
// file modes so Linux tar.gz packages remain executable when built on Windows.
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type fileEntry struct {
	src     string
	name    string
	mode    os.FileMode
	content []byte
}

type entrySet struct {
	top     string
	entries []fileEntry
}

func readEntries(top string, specs []struct {
	src  string
	name string
	mode os.FileMode
}) (entrySet, error) {
	set := entrySet{top: top}
	for _, spec := range specs {
		data, err := os.ReadFile(spec.src)
		if err != nil {
			return entrySet{}, fmt.Errorf("read release input %s: %w", spec.src, err)
		}
		set.entries = append(set.entries, fileEntry{
			src:     spec.src,
			name:    spec.name,
			mode:    spec.mode,
			content: data,
		})
	}
	return set, nil
}

func commonSpecs() []struct {
	src  string
	name string
	mode os.FileMode
} {
	return []struct {
		src  string
		name string
		mode os.FileMode
	}{
		{"release/README.md", "README.md", 0o644},
		{"examples/server.toml.example", "examples/server.toml.example", 0o644},
		{"examples/client.toml.example", "examples/client.toml.example", 0o644},
		{"dst-config/README.md", "dst-config/README.md", 0o644},
		{"dst-config/server.toml.example", "dst-config/server.toml.example", 0o644},
		{"dst-config/client.toml.example", "dst-config/client.toml.example", 0o644},
	}
}

func platformSpecs(osName, arch string) []struct {
	src  string
	name string
	mode os.FileMode
} {
	specs := []struct {
		src  string
		name string
		mode os.FileMode
	}{
		{filepath.Join("dist", "windows-"+arch, "tunnel-server.exe"), "tunnel-server.exe", 0o755},
		{filepath.Join("dist", "windows-"+arch, "tunnel-client.exe"), "tunnel-client.exe", 0o755},
	}
	if osName == "linux" {
		specs = []struct {
			src  string
			name string
			mode os.FileMode
		}{
			{filepath.Join("dist", "linux-"+arch, "tunnel-server"), "tunnel-server", 0o755},
			{filepath.Join("dist", "linux-"+arch, "tunnel-client"), "tunnel-client", 0o755},
		}
	}
	specs = append(specs, commonSpecs()...)
	return specs
}

func dirSet(set entrySet) []string {
	dirs := map[string]struct{}{}
	for _, e := range set.entries {
		dir := filepath.ToSlash(filepath.Dir(e.name))
		for dir != "." && dir != "/" && dir != "" {
			dirs[set.top+"/"+dir] = struct{}{}
			dir = filepath.ToSlash(filepath.Dir(dir))
		}
	}
	out := make([]string, 0, len(dirs)+1)
	for d := range dirs {
		out = append(out, d)
	}
	sort.Strings(out)
	return append([]string{set.top}, out...)
}

func writeZip(path string, set entrySet, now time.Time) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(path)
		}
	}()
	zw := zip.NewWriter(f)
	for _, dir := range dirSet(set) {
		hdr := &zip.FileHeader{Name: dir + "/", Method: zip.Store}
		hdr.Modified = now
		hdr.SetMode(os.ModeDir | 0o755)
		if _, err := zw.CreateHeader(hdr); err != nil {
			return closeZipOnError(zw, f, err)
		}
	}
	for _, e := range set.entries {
		hdr := &zip.FileHeader{Name: set.top + "/" + e.name, Method: zip.Deflate}
		hdr.Modified = now
		hdr.SetMode(e.mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return closeZipOnError(zw, f, err)
		}
		if _, err := w.Write(e.content); err != nil {
			return closeZipOnError(zw, f, err)
		}
	}
	if err := zw.Close(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

func closeZipOnError(zw *zip.Writer, f *os.File, cause error) error {
	_ = zw.Close()
	_ = f.Close()
	return cause
}

func writeTarGz(path string, set entrySet, now time.Time) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(path)
		}
	}()
	gz := gzip.NewWriter(f)
	gz.Header.ModTime = now
	tw := tar.NewWriter(gz)
	writeHeader := func(name string, mode os.FileMode, size int64, typeflag byte) error {
		return tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     int64(mode.Perm()),
			Size:     size,
			ModTime:  now,
			Typeflag: typeflag,
			Format:   tar.FormatPAX,
		})
	}
	for _, dir := range dirSet(set) {
		if err := writeHeader(dir+"/", os.ModeDir|0o755, 0, tar.TypeDir); err != nil {
			return closeTarGzOnError(tw, gz, f, err)
		}
	}
	for _, e := range set.entries {
		if err := writeHeader(set.top+"/"+e.name, e.mode, int64(len(e.content)), tar.TypeReg); err != nil {
			return closeTarGzOnError(tw, gz, f, err)
		}
		if _, err := tw.Write(e.content); err != nil {
			return closeTarGzOnError(tw, gz, f, err)
		}
	}
	if err := tw.Close(); err != nil {
		return closeTarGzOnError(tw, gz, f, err)
	}
	if err := gz.Close(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

func closeTarGzOnError(tw *tar.Writer, gz *gzip.Writer, f *os.File, cause error) error {
	_ = tw.Close()
	_ = gz.Close()
	_ = f.Close()
	return cause
}

func writeStandaloneDir(dir string, set entrySet) error {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	for _, e := range set.entries {
		target := filepath.Join(dir, filepath.FromSlash(e.name))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(target, e.content, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func main() {
	arch := flag.String("arch", "amd64", "target GOARCH directory under dist/")
	root := flag.String("root", ".", "repository root")
	flag.Parse()

	if err := os.Chdir(*root); err != nil {
		fmt.Fprintln(os.Stderr, "releasepack chdir:", err)
		os.Exit(1)
	}
	releaseDir := filepath.Join("dist", "release")
	if err := os.MkdirAll(releaseDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "releasepack:", err)
		os.Exit(1)
	}
	now := time.Now().UTC()

	winSet, err := readEntries("goporttunnel-windows-"+*arch, platformSpecs("windows", *arch))
	if err != nil {
		fmt.Fprintln(os.Stderr, "releasepack:", err)
		fmt.Fprintln(os.Stderr, "run scripts/build.sh or scripts/build.ps1 first")
		os.Exit(1)
	}
	linSet, err := readEntries("goporttunnel-linux-"+*arch, platformSpecs("linux", *arch))
	if err != nil {
		fmt.Fprintln(os.Stderr, "releasepack:", err)
		fmt.Fprintln(os.Stderr, "run scripts/build.sh or scripts/build.ps1 first")
		os.Exit(1)
	}
	dstSpecs := []struct {
		src  string
		name string
		mode os.FileMode
	}{
		{"dst-config/README.md", "README.md", 0o644},
		{"dst-config/server.toml.example", "server.toml.example", 0o644},
		{"dst-config/client.toml.example", "client.toml.example", 0o644},
	}
	dstSet, err := readEntries("dst-config", dstSpecs)
	if err != nil {
		fmt.Fprintln(os.Stderr, "releasepack:", err)
		os.Exit(1)
	}

	winZip := filepath.Join(releaseDir, "goporttunnel-windows-"+*arch+".zip")
	linTar := filepath.Join(releaseDir, "goporttunnel-linux-"+*arch+".tar.gz")
	dstZip := filepath.Join(releaseDir, "goporttunnel-dst-config.zip")
	if err := writeZip(winZip, winSet, now); err != nil {
		fmt.Fprintln(os.Stderr, "releasepack windows zip:", err)
		os.Exit(1)
	}
	if err := writeTarGz(linTar, linSet, now); err != nil {
		fmt.Fprintln(os.Stderr, "releasepack linux tar.gz:", err)
		os.Exit(1)
	}
	if err := writeZip(dstZip, dstSet, now); err != nil {
		fmt.Fprintln(os.Stderr, "releasepack dst-config zip:", err)
		os.Exit(1)
	}
	if err := writeStandaloneDir(filepath.Join(releaseDir, "dst-config"), dstSet); err != nil {
		fmt.Fprintln(os.Stderr, "releasepack standalone dst-config:", err)
		os.Exit(1)
	}

	artifacts := []string{
		filepath.Base(winZip),
		filepath.Base(linTar),
		filepath.Base(dstZip),
	}
	sort.Strings(artifacts)
	var sums strings.Builder
	for _, name := range artifacts {
		sum, err := sha256File(filepath.Join(releaseDir, name))
		if err != nil {
			fmt.Fprintln(os.Stderr, "releasepack checksum:", err)
			os.Exit(1)
		}
		fmt.Fprintf(&sums, "%s  %s\n", sum, name)
	}
	if err := os.WriteFile(filepath.Join(releaseDir, "SHA256SUMS.txt"), []byte(sums.String()), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "releasepack SHA256SUMS.txt:", err)
		os.Exit(1)
	}
	fmt.Println("release archives:")
	for _, name := range artifacts {
		fmt.Println("  " + filepath.ToSlash(filepath.Join("dist/release", name)))
	}
	fmt.Println("  dist/release/dst-config/ (standalone DST config directory)")
	fmt.Println("  dist/release/SHA256SUMS.txt")
}
