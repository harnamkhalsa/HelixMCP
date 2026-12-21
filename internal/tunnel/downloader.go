package tunnel

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"helixmcp/internal/config"
)

const (
	cloudflaredReleaseBase = "https://github.com/cloudflare/cloudflared/releases/latest/download/"
	maxCloudflaredBytes    = 150 * 1024 * 1024 // 150MB safety cap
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
		if goarch == "amd64" {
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

// EnsureCloudflared finds cloudflared or downloads the official release into ~/.helix-mcp/bin.
func EnsureCloudflared(ctx context.Context) (string, error) {
	if p, err := FindCloudflared(); err == nil {
		return p, nil
	}
	asset, isTGZ, err := cloudflaredAsset(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", err
	}
	url := cloudflaredReleaseBase + asset
	dest := CloudflaredManagedPath()
	log.Printf("[tunnel] downloading official cloudflared from %s -> %s", url, dest)
	if err := downloadCloudflared(ctx, url, dest, isTGZ); err != nil {
		return "", err
	}
	return dest, nil
}

func downloadCloudflared(ctx context.Context, downloadURL, dest string, isTGZ bool) error {
	binDir := filepath.Dir(dest)
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return err
	}

	dlCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "HelixMCP/"+config.Version)

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download cloudflared: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download cloudflared failed: HTTP %d", resp.StatusCode)
	}

	tmp, err := os.CreateTemp(binDir, ".cloudflared-tmp-*")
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

	reader := io.LimitReader(resp.Body, maxCloudflaredBytes+1)
	var written int64
	if isTGZ {
		written, err = extractCloudflaredTGZ(reader, tmp)
	} else {
		written, err = io.Copy(tmp, reader)
	}
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("save cloudflared: %w", err)
	}
	if written > maxCloudflaredBytes {
		_ = tmp.Close()
		return errors.New("downloaded cloudflared exceeds 150MB limit")
	}
	if written < 1024 {
		_ = tmp.Close()
		return errors.New("downloaded cloudflared binary appears truncated")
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
	return nil
}

func extractCloudflaredTGZ(r io.Reader, dst io.Writer) (int64, error) {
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
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		clean := filepath.Clean(hdr.Name)
		if strings.Contains(clean, "..") {
			return 0, errors.New("unsafe path inside cloudflared archive")
		}
		if filepath.Base(clean) == "cloudflared" {
			return io.Copy(dst, io.LimitReader(tr, maxCloudflaredBytes+1))
		}
	}
	return 0, errors.New("cloudflared binary not found in tgz archive")
}
