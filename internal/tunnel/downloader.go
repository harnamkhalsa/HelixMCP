package tunnel

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"helixmcp/internal/config"
)

const (
	cloudflaredReleaseBase = "https://github.com/cloudflare/cloudflared/releases/latest/download/"
	maxDownloadBytes       = 150 * 1024 * 1024 // 150MB safety cap
	downloadTimeout        = 10 * time.Minute
	dnsSystemTimeout       = 3500 * time.Millisecond
	responseHeaderTimeout  = 20 * time.Second
	progressInterval       = 400 * time.Millisecond
	dohEndpoint            = "https://1.1.1.1/dns-query"
	dohServerName          = "cloudflare-dns.com"
)

var (
	devTunnelInstallMu   sync.Mutex
	cloudflaredInstallMu sync.Mutex
)

type progressHub struct {
	mu   sync.Mutex
	subs map[uint64]func(string)
	next uint64
	last string
}

func newProgressHub() *progressHub {
	return &progressHub{subs: make(map[uint64]func(string))}
}

func (h *progressHub) subscribe(fn func(string)) func() {
	if fn == nil {
		return func() {}
	}
	h.mu.Lock()
	id := h.next
	h.next++
	h.subs[id] = fn
	last := h.last
	h.mu.Unlock()
	if last != "" {
		fn(last)
	}
	return func() {
		h.mu.Lock()
		delete(h.subs, id)
		h.mu.Unlock()
	}
}

func (h *progressHub) emit(msg string) {
	h.mu.Lock()
	h.last = msg
	fns := make([]func(string), 0, len(h.subs))
	for _, fn := range h.subs {
		fns = append(fns, fn)
	}
	h.mu.Unlock()
	for _, fn := range fns {
		fn(msg)
	}
}

func (h *progressHub) reset() {
	h.mu.Lock()
	h.last = ""
	h.mu.Unlock()
}

var (
	devTunnelProgress   = newProgressHub()
	cloudflaredProgress = newProgressHub()
)

// ManagedBinDir returns ~/.helix-mcp/bin (or $HELIX_MCP_HOME/bin).
func ManagedBinDir() string {
	return filepath.Join(config.DefaultStateDir(), "bin")
}

func exeName(base string) string {
	if runtime.GOOS == "windows" {
		return base + ".exe"
	}
	return base
}

// CloudflaredManagedPath returns the managed cloudflared binary path inside ~/.helix-mcp/bin.
func CloudflaredManagedPath() string {
	return filepath.Join(ManagedBinDir(), exeName("cloudflared"))
}

// DevTunnelManagedPath returns the managed devtunnel binary path inside ~/.helix-mcp/bin.
func DevTunnelManagedPath() string {
	return filepath.Join(ManagedBinDir(), exeName("devtunnel"))
}

// FindCloudflared locates an already-installed cloudflared binary without downloading.
func FindCloudflared() (string, error) {
	managed := CloudflaredManagedPath()
	if fi, err := os.Stat(managed); err == nil && !fi.IsDir() {
		return managed, nil
	}
	if p, err := exec.LookPath("cloudflared"); err == nil {
		return p, nil
	}
	if home, herr := os.UserHomeDir(); herr == nil && home != "" {
		localBin := filepath.Join(home, ".local", "bin", exeName("cloudflared"))
		if fi, err := os.Stat(localBin); err == nil && !fi.IsDir() {
			return localBin, nil
		}
	}
	return "", fmt.Errorf("cloudflared not found in %s or PATH", managed)
}

func cloudflaredAsset(goos, goarch string) (asset string, isTGZ bool, err error) {
	switch goos {
	case "linux":
		switch goarch {
		case "amd64":
			return "cloudflared-linux-amd64", false, nil
		case "arm64":
			return "cloudflared-linux-arm64", false, nil
		}
	case "windows":
		switch goarch {
		case "amd64", "arm64":
			return "cloudflared-windows-amd64.exe", false, nil
		}
	case "darwin":
		switch goarch {
		case "arm64":
			return "cloudflared-darwin-arm64.tgz", true, nil
		case "amd64":
			return "cloudflared-darwin-amd64.tgz", true, nil
		}
	}
	return "", false, fmt.Errorf("no prebuilt cloudflared binary for %s/%s", goos, goarch)
}

func devTunnelAsset(goos, goarch string) (downloadURL string, format string, err error) {
	switch goos {
	case "linux":
		switch goarch {
		case "amd64":
			return "https://aka.ms/TunnelsCliDownload/linux-x64", "raw", nil
		case "arm64":
			return "https://aka.ms/TunnelsCliDownload/linux-arm64", "raw", nil
		}
	case "windows":
		switch goarch {
		case "amd64", "arm64":
			return "https://aka.ms/TunnelsCliDownload/win-x64", "raw", nil
		}
	case "darwin":
		switch goarch {
		case "arm64":
			return "https://aka.ms/TunnelsCliDownload/osx-arm64-zip", "zip", nil
		case "amd64":
			return "https://aka.ms/TunnelsCliDownload/osx-x64-zip", "zip", nil
		}
	}
	return "", "", fmt.Errorf("no prebuilt devtunnel binary for %s/%s", goos, goarch)
}

// EnsureCloudflared finds cloudflared or downloads the official release into ~/.helix-mcp/bin.
func EnsureCloudflared(ctx context.Context) (string, error) {
	return EnsureCloudflaredWithProgress(ctx, nil)
}

// EnsureCloudflaredWithProgress finds cloudflared or downloads the official release with live progress updates.
func EnsureCloudflaredWithProgress(ctx context.Context, onProgress func(string)) (string, error) {
	if p, err := FindCloudflared(); err == nil {
		return p, nil
	}
	unsub := cloudflaredProgress.subscribe(onProgress)
	defer unsub()

	cloudflaredInstallMu.Lock()
	defer cloudflaredInstallMu.Unlock()

	if p, err := FindCloudflared(); err == nil {
		return p, nil
	}
	asset, isTGZ, err := cloudflaredAsset(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", err
	}
	format := "raw"
	if isTGZ {
		format = "tgz"
	}
	downloadURL := cloudflaredReleaseBase + asset
	dest := CloudflaredManagedPath()
	log.Printf("[tunnel] downloading official cloudflared from %s -> %s", downloadURL, dest)
	cloudflaredProgress.reset()
	defer cloudflaredProgress.reset()
	if err := downloadBinary(ctx, "cloudflared", downloadURL, dest, format, cloudflaredProgress.emit); err != nil {
		return "", err
	}
	return dest, nil
}

// EnsureDevTunnel finds devtunnel or downloads the official release into ~/.helix-mcp/bin with live progress updates.
func EnsureDevTunnel(ctx context.Context, onProgress func(string)) (string, error) {
	if p, err := FindDevTunnel(); err == nil {
		return p, nil
	}
	unsub := devTunnelProgress.subscribe(onProgress)
	defer unsub()

	devTunnelInstallMu.Lock()
	defer devTunnelInstallMu.Unlock()

	if p, err := FindDevTunnel(); err == nil {
		return p, nil
	}
	downloadURL, format, err := devTunnelAsset(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", err
	}
	dest := DevTunnelManagedPath()
	log.Printf("[tunnel] downloading official devtunnel from %s -> %s", downloadURL, dest)
	devTunnelProgress.reset()
	defer devTunnelProgress.reset()
	if err := downloadBinary(ctx, "devtunnel", downloadURL, dest, format, devTunnelProgress.emit); err != nil {
		return "", err
	}
	return dest, nil
}

// newResilientHTTPClient builds an HTTP client that tries system DNS (3.5s timeout)
// and transparently falls back to Cloudflare 1.1.1.1 DNS-over-HTTPS while preserving
// full outer TLS SNI and X.509 certificate verification.
func newResilientHTTPClient() *http.Client {
	baseDialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	dohClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return baseDialer.DialContext(ctx, "tcp4", "1.1.1.1:443")
			},
			TLSHandshakeTimeout: 5 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				ServerName: dohServerName,
			},
		},
	}

	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ResponseHeaderTimeout: responseHeaderTimeout,
		TLSHandshakeTimeout:   15 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil || net.ParseIP(host) != nil {
				return baseDialer.DialContext(ctx, network, addr)
			}

			// 1. Try system DNS first with a 3.5s timeout.
			dnsCtx, dnsCancel := context.WithTimeout(ctx, dnsSystemTimeout)
			ipAddrs, dnsErr := net.DefaultResolver.LookupIPAddr(dnsCtx, host)
			dnsCancel()

			if dnsErr == nil && len(ipAddrs) > 0 {
				var lastErr error
				for _, ia := range ipAddrs {
					conn, dialErr := baseDialer.DialContext(ctx, network, net.JoinHostPort(ia.IP.String(), port))
					if dialErr == nil {
						return conn, nil
					}
					lastErr = dialErr
				}
				return nil, lastErr
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}

			// 2. System DNS failed or timed out — fall back to 1.1.1.1 DNS-over-HTTPS.
			log.Printf("[tunnel] system DNS lookup failed for %s (%v); falling back to DoH (1.1.1.1)", host, dnsErr)
			dohIPs, dohErr := resolveDoH(ctx, dohClient, host)
			if dohErr != nil {
				return nil, fmt.Errorf("system DNS (%v) and DoH fallback (%w) failed for %s", dnsErr, dohErr, host)
			}
			var lastErr error
			for _, ip := range dohIPs {
				conn, dialErr := baseDialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip, port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	return &http.Client{Transport: tr}
}

func resolveDoH(ctx context.Context, dohClient *http.Client, host string) ([]string, error) {
	u := dohEndpoint + "?name=" + url.QueryEscape(host) + "&type=A"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Host = dohServerName
	req.Header.Set("Accept", "application/dns-json")

	resp, err := dohClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	return parseDoHResponse(io.LimitReader(resp.Body, 64*1024))
}

func parseDoHResponse(r io.Reader) ([]string, error) {
	var doc struct {
		Status int `json:"Status"`
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, err
	}
	if doc.Status != 0 {
		return nil, fmt.Errorf("DoH DNS status %d", doc.Status)
	}
	var ips []string
	for _, ans := range doc.Answer {
		if ans.Type != 1 {
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(ans.Data))
		if ip != nil && ip.To4() != nil {
			ips = append(ips, ip.To4().String())
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("DoH returned no A records")
	}
	return ips, nil
}

type progressReader struct {
	r          io.Reader
	toolName   string
	total      int64
	downloaded int64
	lastEmit   time.Time
	onProgress func(string)
}

func (pr *progressReader) Read(p []byte) (int, error) {
	n, err := pr.r.Read(p)
	if n > 0 {
		pr.downloaded += int64(n)
		if pr.onProgress != nil {
			now := time.Now()
			if pr.lastEmit.IsZero() || now.Sub(pr.lastEmit) >= progressInterval || errors.Is(err, io.EOF) {
				pr.lastEmit = now
				pr.emit()
			}
		}
	}
	return n, err
}

func (pr *progressReader) emit() {
	dlMB := float64(pr.downloaded) / (1024 * 1024)
	if pr.total > 0 {
		totMB := float64(pr.total) / (1024 * 1024)
		pct := int(pr.downloaded * 100 / pr.total)
		if pct > 100 {
			pct = 100
		}
		if pct < 0 {
			pct = 0
		}
		pr.onProgress(fmt.Sprintf("Auto-installing official %s for %s/%s: %.1f / %.1f MB (%d%%)...",
			pr.toolName, runtime.GOOS, runtime.GOARCH, dlMB, totMB, pct))
		return
	}
	pr.onProgress(fmt.Sprintf("Auto-installing official %s for %s/%s: %.1f MB downloaded...",
		pr.toolName, runtime.GOOS, runtime.GOARCH, dlMB))
}

func downloadBinary(ctx context.Context, toolName, downloadURL, dest, format string, onProgress func(string)) error {
	binDir := filepath.Dir(dest)
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return err
	}

	dlCtx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()

	if onProgress != nil {
		onProgress(fmt.Sprintf("Auto-installing official %s for %s/%s: connecting...", toolName, runtime.GOOS, runtime.GOARCH))
	}

	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "HelixMCP/"+config.Version)

	client := newResilientHTTPClient()
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", toolName, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s failed: HTTP %d", toolName, resp.StatusCode)
	}

	tmp, err := os.CreateTemp(binDir, "."+toolName+"-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	pr := &progressReader{
		r:          resp.Body,
		toolName:   toolName,
		total:      resp.ContentLength,
		onProgress: onProgress,
	}
	limited := io.LimitReader(pr, maxDownloadBytes+1)

	var written int64
	switch format {
	case "raw":
		written, err = io.Copy(tmp, limited)
	case "tgz":
		written, err = extractTGZBinary(limited, tmp, toolName)
	case "zip":
		zipTmp, zerr := os.CreateTemp(binDir, "."+toolName+"-zip-*")
		if zerr != nil {
			_ = tmp.Close()
			return zerr
		}
		zipTmpName := zipTmp.Name()
		defer func() { _ = os.Remove(zipTmpName) }()

		zipBytes, cerr := io.Copy(zipTmp, limited)
		closeErr := zipTmp.Close()
		if cerr != nil {
			_ = tmp.Close()
			return fmt.Errorf("download %s archive: %w", toolName, cerr)
		}
		if closeErr != nil {
			_ = tmp.Close()
			return fmt.Errorf("close %s archive: %w", toolName, closeErr)
		}
		if zipBytes > maxDownloadBytes {
			_ = tmp.Close()
			return fmt.Errorf("downloaded %s archive exceeds 150MB limit", toolName)
		}
		if onProgress != nil {
			onProgress(fmt.Sprintf("Auto-installing official %s for %s/%s: extracting archive...", toolName, runtime.GOOS, runtime.GOARCH))
		}
		written, err = extractZipBinary(zipTmpName, tmp, toolName, toolName+".exe")
	default:
		_ = tmp.Close()
		return fmt.Errorf("unsupported archive format %q", format)
	}
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("save %s: %w", toolName, err)
	}
	if written > maxDownloadBytes {
		_ = tmp.Close()
		return fmt.Errorf("downloaded %s exceeds 150MB limit", toolName)
	}
	if written < 1024 {
		_ = tmp.Close()
		return fmt.Errorf("downloaded %s binary appears truncated", toolName)
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o755); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return err
	}
	cleanup = false
	if onProgress != nil {
		onProgress(fmt.Sprintf("Installed official %s for %s/%s.", toolName, runtime.GOOS, runtime.GOARCH))
	}
	return nil
}

func hasUnsafeArchivePath(name string) bool {
	if name == "" {
		return true
	}
	norm := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(norm, "/") {
		return true
	}
	if len(norm) >= 2 && norm[1] == ':' && ((norm[0] >= 'a' && norm[0] <= 'z') || (norm[0] >= 'A' && norm[0] <= 'Z')) {
		return true
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	clean := filepath.Clean(norm)
	return clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../")
}

func extractTGZBinary(r io.Reader, dst io.Writer, targetBase string) (int64, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return 0, fmt.Errorf("open tgz gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, fmt.Errorf("read tgz tar: %w", err)
		}
		if hasUnsafeArchivePath(hdr.Name) {
			return 0, fmt.Errorf("unsafe path inside %s archive", targetBase)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		clean := filepath.Clean(strings.ReplaceAll(hdr.Name, "\\", "/"))
		base := filepath.Base(clean)
		if base == targetBase || base == targetBase+".exe" {
			return io.Copy(dst, io.LimitReader(tr, maxDownloadBytes+1))
		}
	}
	return 0, fmt.Errorf("%s binary not found in tgz archive", targetBase)
}

func extractZipBinary(zipPath string, dst io.Writer, targetNames ...string) (int64, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return 0, fmt.Errorf("open zip archive: %w", err)
	}
	defer func() { _ = zr.Close() }()

	want := make(map[string]bool, len(targetNames))
	for _, n := range targetNames {
		want[n] = true
	}

	for _, f := range zr.File {
		if hasUnsafeArchivePath(f.Name) {
			return 0, fmt.Errorf("unsafe path inside zip archive: %s", f.Name)
		}
		if !f.Mode().IsRegular() {
			continue
		}
		clean := filepath.Clean(strings.ReplaceAll(f.Name, "\\", "/"))
		if !want[filepath.Base(clean)] {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return 0, fmt.Errorf("open zip entry %s: %w", f.Name, err)
		}
		n, copyErr := io.Copy(dst, io.LimitReader(rc, maxDownloadBytes+1))
		closeErr := rc.Close()
		if copyErr != nil {
			return 0, fmt.Errorf("extract zip entry %s: %w", f.Name, copyErr)
		}
		if closeErr != nil {
			return 0, fmt.Errorf("close zip entry %s: %w", f.Name, closeErr)
		}
		return n, nil
	}
	return 0, fmt.Errorf("target binary not found in zip archive")
}
