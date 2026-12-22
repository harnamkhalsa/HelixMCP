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

const devTunnelAuthHint = "Sign in once with GitHub or Microsoft in Card #3 below — no terminal needed."

var (
	devTunnelURLRe    = regexp.MustCompile(`https://[a-zA-Z0-9.-]+\.devtunnels\.ms`)
	devTunnelIDRe     = regexp.MustCompile(`(?i)\b([a-z0-9][a-z0-9-]{4,60}\.[a-z0-9-]+)\b`)
	deviceLoginURLRe  = regexp.MustCompile(`https://(?:github\.com/login/device|login\.microsoft(?:online)?\.com/device|microsoft\.com/devicelogin)[^\s"'<>]*`)
	deviceLoginCodeRe = regexp.MustCompile(`(?i)\bcode\s*[:=]?\s*([A-Z0-9]{4,12}(?:-[A-Z0-9]{3,8})?)\b`)
)

// FindDevTunnel locates the official devtunnel CLI binary without downloading.
func FindDevTunnel() (string, error) {
	managed := DevTunnelManagedPath()
	if fi, err := os.Stat(managed); err == nil && !fi.IsDir() {
		return managed, nil
	}
	if p, err := exec.LookPath("devtunnel"); err == nil {
		return p, nil
	}
	if home, herr := os.UserHomeDir(); herr == nil && home != "" {
		localBin := filepath.Join(home, ".local", "bin", exeName("devtunnel"))
		if fi, err := os.Stat(localBin); err == nil && !fi.IsDir() {
			return localBin, nil
		}
	}
	return "", errors.New("devtunnel CLI not installed yet — click 1-Click Sign in in Card #3 to auto-install")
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
		return true, false, devTunnelAuthHint
	}
	return true, true, msg
}

// ParseDevTunnelURL extracts an https://*.devtunnels.ms forwarding origin from CLI output,
// ignoring the "-inspect.<cluster>.devtunnels.ms" network traffic inspector UI URL.
func ParseDevTunnelURL(line string) string {
	lowLine := strings.ToLower(line)
	if strings.Contains(lowLine, "inspect network") {
		return ""
	}
	for _, raw := range devTunnelURLRe.FindAllString(line, -1) {
		u := strings.TrimRight(raw, "/.,;:)")
		if strings.Contains(strings.ToLower(u), "-inspect.") {
			continue
		}
		return u
	}
	return ""
}

// ParseDevTunnelDeviceLogin extracts the verification URL and one-time device code
// from GitHub or Microsoft devtunnel device-login output lines.
func ParseDevTunnelDeviceLogin(line string) (verifyURL string, code string) {
	if m := deviceLoginURLRe.FindString(line); m != "" {
		verifyURL = strings.TrimRight(m, ".,;:)")
	}
	if m := deviceLoginCodeRe.FindStringSubmatch(line); len(m) > 1 {
		code = strings.TrimSpace(m[1])
	}
	return verifyURL, code
}

// DevTunnelLoginSnapshot captures the live state of a managed 1-click device login flow.
type DevTunnelLoginSnapshot struct {
	State    string `json:"state"`
	Provider string `json:"provider,omitempty"`
	URL      string `json:"url,omitempty"`
	Code     string `json:"code,omitempty"`
	Message  string `json:"message,omitempty"`
}

// DevTunnelLoginManager manages auto-installing devtunnel and running device-code browser login.
type DevTunnelLoginManager struct {
	mu       sync.Mutex
	snap     DevTunnelLoginSnapshot
	cancel   context.CancelFunc
	seq      uint64
	onChange func()
}

// NewDevTunnelLoginManager constructs a thread-safe DevTunnelLoginManager.
func NewDevTunnelLoginManager(onChange func()) *DevTunnelLoginManager {
	return &DevTunnelLoginManager{
		snap:     DevTunnelLoginSnapshot{State: "idle"},
		onChange: onChange,
	}
}

// Snapshot returns the current login state snapshot.
func (m *DevTunnelLoginManager) Snapshot() DevTunnelLoginSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snap
}

func (m *DevTunnelLoginManager) setIfSeq(seq uint64, next DevTunnelLoginSnapshot) bool {
	m.mu.Lock()
	if m.seq != seq {
		m.mu.Unlock()
		return false
	}
	m.snap = next
	cb := m.onChange
	m.mu.Unlock()
	if cb != nil {
		cb()
	}
	return true
}

// Cancel terminates any in-flight login or installation flow.
func (m *DevTunnelLoginManager) Cancel() {
	m.mu.Lock()
	m.seq++
	cancel := m.cancel
	m.cancel = nil
	m.snap = DevTunnelLoginSnapshot{State: "idle"}
	cb := m.onChange
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if cb != nil {
		cb()
	}
}

// Start auto-installs devtunnel if missing and starts GitHub or Microsoft device-code login.
// Pass a long-lived context (e.g. context.Background()), never a short HTTP request context.
func (m *DevTunnelLoginManager) Start(parentCtx context.Context, provider string, onSuccess func()) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	prov := "github"
	provLabel := "GitHub"
	args := []string{"user", "login", "-g", "-d"}
	if strings.EqualFold(strings.TrimSpace(provider), "microsoft") {
		prov = "microsoft"
		provLabel = "Microsoft"
		args = []string{"user", "login", "-e", "-d"}
	}

	initState := "starting"
	initMsg := "Starting " + provLabel + " sign-in..."
	if _, err := FindDevTunnel(); err != nil {
		initState = "installing"
		initMsg = "Preparing official devtunnel auto-installer..."
	}

	m.mu.Lock()
	prevCancel := m.cancel
	m.seq++
	mySeq := m.seq
	ctx, cancel := context.WithTimeout(parentCtx, 15*time.Minute)
	m.cancel = cancel
	m.snap = DevTunnelLoginSnapshot{
		State:    initState,
		Provider: prov,
		Message:  initMsg,
	}
	cb := m.onChange
	m.mu.Unlock()

	if prevCancel != nil {
		prevCancel()
	}
	if cb != nil {
		cb()
	}

	go func() {
		defer cancel()

		bin, err := EnsureDevTunnel(ctx, func(msg string) {
			m.setIfSeq(mySeq, DevTunnelLoginSnapshot{
				State:    "installing",
				Provider: prov,
				Message:  msg,
			})
		})
		if err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				return
			}
			m.setIfSeq(mySeq, DevTunnelLoginSnapshot{
				State:    "error",
				Provider: prov,
				Message:  err.Error(),
			})
			return
		}

		if !m.setIfSeq(mySeq, DevTunnelLoginSnapshot{
			State:    "starting",
			Provider: prov,
			Message:  "Requesting one-time " + provLabel + " sign-in code...",
		}) {
			return
		}

		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.WaitDelay = 3 * time.Second
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			m.setIfSeq(mySeq, DevTunnelLoginSnapshot{State: "error", Provider: prov, Message: err.Error()})
			return
		}
		stderr, err := cmd.StderrPipe()
		if err != nil {
			m.setIfSeq(mySeq, DevTunnelLoginSnapshot{State: "error", Provider: prov, Message: err.Error()})
			return
		}
		if err := cmd.Start(); err != nil {
			m.setIfSeq(mySeq, DevTunnelLoginSnapshot{State: "error", Provider: prov, Message: err.Error()})
			return
		}

		var (
			scanMu    sync.Mutex
			foundURL  string
			foundCode string
			tailLines []string
		)
		scan := func(r io.Reader, wg *sync.WaitGroup) {
			defer wg.Done()
			sc := bufio.NewScanner(r)
			sc.Buffer(make([]byte, 0, 16*1024), 128*1024)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" {
					continue
				}
				u, c := ParseDevTunnelDeviceLogin(line)
				scanMu.Lock()
				tailLines = append(tailLines, line)
				if len(tailLines) > 6 {
					tailLines = tailLines[len(tailLines)-6:]
				}
				if u != "" {
					foundURL = u
				}
				if c != "" {
					foundCode = c
				}
				readyURL, readyCode := foundURL, foundCode
				scanMu.Unlock()

				if readyURL != "" && readyCode != "" {
					m.setIfSeq(mySeq, DevTunnelLoginSnapshot{
						State:    "code_ready",
						Provider: prov,
						URL:      readyURL,
						Code:     readyCode,
						Message:  "Copy the code below and approve sign-in in your browser.",
					})
				}
			}
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go scan(stdout, &wg)
		go scan(stderr, &wg)

		waitErr := cmd.Wait()
		wg.Wait()

		if errors.Is(ctx.Err(), context.Canceled) {
			return
		}
		if waitErr == nil {
			if m.setIfSeq(mySeq, DevTunnelLoginSnapshot{
				State:    "succeeded",
				Provider: prov,
				Message:  "Signed in with " + provLabel + "! Connecting your Dev Tunnel...",
			}) && onSuccess != nil {
				onSuccess()
			}
			return
		}

		msg := waitErr.Error()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			msg = "Sign-in timed out. Click the button again to generate a fresh code."
		} else {
			scanMu.Lock()
			if len(tailLines) > 0 {
				msg = strings.Join(tailLines, " | ")
			}
			scanMu.Unlock()
		}
		m.setIfSeq(mySeq, DevTunnelLoginSnapshot{
			State:    "error",
			Provider: prov,
			Message:  msg,
		})
	}()
}

// Logout signs out the local devtunnel CLI session and resets login state.
func (m *DevTunnelLoginManager) Logout(ctx context.Context) error {
	m.Cancel()
	bin, err := FindDevTunnel()
	if err != nil {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, lerr := exec.CommandContext(cctx, bin, "user", "logout").CombinedOutput()
	if m.onChange != nil {
		m.onChange()
	}
	if lerr != nil {
		return fmt.Errorf("devtunnel logout failed: %w (%s)", lerr, strings.TrimSpace(string(out)))
	}
	return nil
}

func createPersistentDevTunnel(ctx context.Context, bin string, port int) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	out, err := exec.CommandContext(cctx, bin, "create", "-a", "--json").CombinedOutput()
	raw := strings.TrimSpace(string(out))
	low := strings.ToLower(raw)
	if strings.Contains(low, "not logged in") || strings.Contains(low, "login required") || strings.Contains(low, "unauthorized") {
		return "", errors.New("AUTH_REQUIRED: " + devTunnelAuthHint)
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
				return "", errors.New("AUTH_REQUIRED: " + devTunnelAuthHint)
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
				onState("AUTH_REQUIRED", devTunnelAuthHint)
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
				onState("AUTH_REQUIRED", devTunnelAuthHint)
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
		return errors.New("AUTH_REQUIRED: " + devTunnelAuthHint)
	}
	return waitErr
}
