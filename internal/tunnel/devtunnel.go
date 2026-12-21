package tunnel

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"helixmcp/internal/config"
)

var (
	devTunnelURLRe = regexp.MustCompile(`https://[a-zA-Z0-9.-]+\.devtunnels\.ms`)
	devTunnelIDRe  = regexp.MustCompile(`(?i)\b([a-z0-9][a-z0-9-]{4,60}\.[a-z0-9-]+)\b`)
)

// FindDevTunnel locates Microsoft/GitHub devtunnel CLI binary.
func FindDevTunnel() (string, error) {
	managed := filepath.Join(ManagedBinDir(), exeName("devtunnel"))
	if fi, err := os.Stat(managed); err == nil && !fi.IsDir() {
		return managed, nil
	}
	p, err := exec.LookPath("devtunnel")
	if err != nil {
		return "", errors.New("devtunnel CLI not found; install from https://aka.ms/devtunnels/cli")
	}
	return p, nil
}

// DevTunnelStatus checks whether devtunnel is installed and signed in.
func DevTunnelStatus(ctx context.Context) (installed bool, loggedIn bool, detail string) {
	bin, err := FindDevTunnel()
	if err != nil {
		return false, false, err.Error()
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, bin, "user", "show").CombinedOutput()
	msg := strings.TrimSpace(string(out))
	low := strings.ToLower(msg)
	if err != nil || strings.Contains(low, "not logged in") || strings.Contains(low, "login required") || msg == "" {
		if msg == "" {
			msg = "Run: devtunnel user login -g"
		}
		return true, false, msg
	}
	return true, true, msg
}

// ParseDevTunnelURL extracts an https://*.devtunnels.ms origin from CLI output.
func ParseDevTunnelURL(line string) string {
	return strings.TrimRight(devTunnelURLRe.FindString(line), "/.,;:)")
}

func createPersistentDevTunnel(ctx context.Context, bin string, port int) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	out, err := exec.CommandContext(cctx, bin, "create", "-a", "--json").CombinedOutput()
	raw := strings.TrimSpace(string(out))
	low := strings.ToLower(raw)
	if strings.Contains(low, "not logged in") || strings.Contains(low, "login required") || strings.Contains(low, "unauthorized") {
		return "", errors.New("AUTH_REQUIRED: Run 'devtunnel user login -g' first")
	}

	var id string
	var parsed struct {
		Tunnel struct {
			TunnelID string `json:"tunnelId"`
		} `json:"tunnel"`
		TunnelID string `json:"tunnelId"`
	}
	if json.Unmarshal(out, &parsed) == nil {
		if parsed.TunnelID != "" {
			id = parsed.TunnelID
		} else if parsed.Tunnel.TunnelID != "" {
			id = parsed.Tunnel.TunnelID
		}
	}
	if id == "" {
		// Fallback without --json flag for older CLI versions.
		out2, err2 := exec.CommandContext(cctx, bin, "create", "-a").CombinedOutput()
		raw2 := strings.TrimSpace(string(out2))
		if err2 != nil {
			l2 := strings.ToLower(raw2)
			if strings.Contains(l2, "not logged in") || strings.Contains(l2, "login required") {
				return "", errors.New("AUTH_REQUIRED: Run 'devtunnel user login -g' first")
			}
			return "", fmt.Errorf("devtunnel create failed: %w (%s)", err2, raw2)
		}
		if m := devTunnelIDRe.FindStringSubmatch(raw2); len(m) > 1 {
			id = m[1]
		}
		if id == "" && err != nil {
			return "", fmt.Errorf("devtunnel create failed: %w (%s)", err, raw)
		}
	}
	if id == "" {
		return "", fmt.Errorf("could not parse tunnel ID from devtunnel output: %s", raw)
	}

	// Register port anonymously for incoming HTTPS traffic.
	portOut, perr := exec.CommandContext(cctx, bin, "port", "create", id, "-p", fmt.Sprintf("%d", port)).CombinedOutput()
	if perr != nil && !strings.Contains(strings.ToLower(string(portOut)), "already exists") {
		return "", fmt.Errorf("devtunnel port create failed: %w (%s)", perr, strings.TrimSpace(string(portOut)))
	}
	return id, nil
}

// runDevTunnelOnce starts `devtunnel host <id>` and streams its HTTPS URL until exit or ctx cancel.
func runDevTunnelOnce(ctx context.Context, bin string, store *config.Store, port int, onURL func(string), onState func(state, lastErr string)) error {
	var tunnelID string
	if store != nil {
		if cfg, err := store.LoadRawConfig(); err == nil {
			tunnelID = strings.TrimSpace(cfg.DevTunnelID)
		}
	}
	if tunnelID == "" {
		onState("CONNECTING", "")
		id, err := createPersistentDevTunnel(ctx, bin, port)
		if err != nil {
			if strings.HasPrefix(err.Error(), "AUTH_REQUIRED:") {
				onState("AUTH_REQUIRED", strings.TrimPrefix(err.Error(), "AUTH_REQUIRED: "))
				return err
			}
			return err
		}
		tunnelID = id
		if store != nil {
			if cfg, err := store.LoadRawConfig(); err == nil {
				cfg.DevTunnelID = tunnelID
				_ = store.SaveConfig(cfg)
			}
		}
		log.Printf("[tunnel] created persistent Dev Tunnel ID: %s", tunnelID)
	}

	cmd := exec.CommandContext(ctx, bin, "host", tunnelID)
	cmd.WaitDelay = 3 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}

	var authErrMu sync.Mutex
	authRequired := false
	scan := func(r io.Reader, wg *sync.WaitGroup) {
		defer wg.Done()
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 16*1024), 128*1024)
		for sc.Scan() {
			line := sc.Text()
			low := strings.ToLower(line)
			if strings.Contains(low, "not logged in") || strings.Contains(low, "login required") {
				authErrMu.Lock()
				authRequired = true
				authErrMu.Unlock()
				onState("AUTH_REQUIRED", "Run: devtunnel user login -g")
			}
			if found := ParseDevTunnelURL(line); found != "" {
				onURL(found)
				onState("CONNECTED", "")
				log.Printf("[tunnel] Dev Tunnel live: %s/mcp", found)
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go scan(stdout, &wg)
	go scan(stderr, &wg)

	waitErr := cmd.Wait()
	wg.Wait()

	authErrMu.Lock()
	isAuth := authRequired
	authErrMu.Unlock()
	if isAuth {
		return errors.New("AUTH_REQUIRED: Run 'devtunnel user login -g'")
	}
	return waitErr
}
