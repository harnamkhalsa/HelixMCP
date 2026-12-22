package tunnel

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"helixmcp/internal/config"
	"helixmcp/internal/relay"
)

var tryCloudflareRe = regexp.MustCompile(`https://[a-zA-Z0-9-]+\.trycloudflare\.com`)

// ParseTryCloudflareURL extracts the quick-tunnel HTTPS URL from a log line.
func ParseTryCloudflareURL(line string) string {
	return tryCloudflareRe.FindString(line)
}

// Options configures a Supervisor mode run.
type Options struct {
	Mode       string
	Port       int
	TunnelName string
	Hostname   string
	RelayURL   string
	Handle     string
	Secret     string
	Store      *config.Store
	Handler    http.Handler
}

// Snapshot captures live supervisor state for status.json and the local dashboard UI.
type Snapshot struct {
	Mode      string
	State     string
	PublicURL string
	LastError string
	Handle    string
}

// Supervisor manages all 5 free tunnel modes (plus "off") with live hot-reload.
type Supervisor struct {
	mu       sync.RWMutex
	opts     Options
	state    string
	pubURL   string
	lastErr  string
	onChange func(Snapshot)

	runMu     sync.Mutex
	parentCtx context.Context
	cancelRun context.CancelFunc
	doneCh    chan struct{}
}

// NewSupervisor creates a tunnel supervisor with live state notifications.
func NewSupervisor(opts Options, onChange func(Snapshot)) *Supervisor {
	pub := ""
	initState := "LOCAL ONLY"
	if opts.Mode == "named" && opts.Hostname != "" {
		pub = "https://" + opts.Hostname
		initState = "CONNECTING"
	} else if opts.Mode != "off" && opts.Mode != "" {
		initState = "CONNECTING"
	}
	return &Supervisor{
		opts:     opts,
		state:    initState,
		pubURL:   pub,
		onChange: onChange,
	}
}

// SetHandler sets the local HTTP handler used by relay/custom-worker modes.
func (s *Supervisor) SetHandler(h http.Handler) {
	s.mu.Lock()
	s.opts.Handler = h
	s.mu.Unlock()
}

// PublicURL returns the current public HTTPS origin (or relay /u/<handle> base URL), if active.
func (s *Supervisor) PublicURL() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pubURL
}

// Snapshot returns a thread-safe snapshot of current tunnel state.
func (s *Supervisor) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return Snapshot{
		Mode:      s.opts.Mode,
		State:     s.state,
		PublicURL: s.pubURL,
		LastError: s.lastErr,
		Handle:    s.opts.Handle,
	}
}

func (s *Supervisor) update(state, pubURL, lastErr string) {
	s.mu.Lock()
	s.state = state
	s.pubURL = pubURL
	s.lastErr = lastErr
	snap := Snapshot{
		Mode:      s.opts.Mode,
		State:     s.state,
		PublicURL: s.pubURL,
		LastError: s.lastErr,
		Handle:    s.opts.Handle,
	}
	cb := s.onChange
	s.mu.Unlock()
	if cb != nil {
		cb(snap)
	}
}

func (s *Supervisor) updateStateOnly(state, lastErr string) {
	s.mu.Lock()
	s.state = state
	s.lastErr = lastErr
	snap := Snapshot{
		Mode:      s.opts.Mode,
		State:     s.state,
		PublicURL: s.pubURL,
		LastError: s.lastErr,
		Handle:    s.opts.Handle,
	}
	cb := s.onChange
	s.mu.Unlock()
	if cb != nil {
		cb(snap)
	}
}

func (s *Supervisor) updateURLOnly(pubURL string) {
	s.mu.Lock()
	s.pubURL = pubURL
	snap := Snapshot{
		Mode:      s.opts.Mode,
		State:     s.state,
		PublicURL: s.pubURL,
		LastError: s.lastErr,
		Handle:    s.opts.Handle,
	}
	cb := s.onChange
	s.mu.Unlock()
	if cb != nil {
		cb(snap)
	}
}

// Start launches the active tunnel mode in the background.
func (s *Supervisor) Start(parentCtx context.Context) {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	s.parentCtx = parentCtx
	s.launchLocked()
}

// Restart cancels the active tunnel mode cleanly and launches newOpts live.
func (s *Supervisor) Restart(newOpts Options) {
	s.runMu.Lock()
	defer s.runMu.Unlock()

	if s.cancelRun != nil {
		s.cancelRun()
		if s.doneCh != nil {
			select {
			case <-s.doneCh:
			case <-time.After(4 * time.Second):
			}
		}
	}

	s.mu.Lock()
	if newOpts.Handler == nil {
		newOpts.Handler = s.opts.Handler
	}
	if newOpts.Store == nil {
		newOpts.Store = s.opts.Store
	}
	if newOpts.Port <= 0 {
		newOpts.Port = s.opts.Port
	}
	s.opts = newOpts
	s.pubURL = ""
	s.lastErr = ""
	if newOpts.Mode == "off" {
		s.state = "LOCAL ONLY"
	} else {
		s.state = "CONNECTING"
	}
	s.mu.Unlock()

	if s.parentCtx == nil {
		s.parentCtx = context.Background()
	}
	s.launchLocked()
}

// Stop cancels any active tunnel subprocess or WebSocket session.
func (s *Supervisor) Stop() {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	if s.cancelRun != nil {
		s.cancelRun()
		if s.doneCh != nil {
			select {
			case <-s.doneCh:
			case <-time.After(4 * time.Second):
			}
		}
		s.cancelRun = nil
		s.doneCh = nil
	}
}

func (s *Supervisor) launchLocked() {
	modeCtx, cancel := context.WithCancel(s.parentCtx)
	done := make(chan struct{})
	s.cancelRun = cancel
	s.doneCh = done

	s.mu.RLock()
	opts := s.opts
	s.mu.RUnlock()

	go func() {
		defer close(done)
		if err := s.runMode(modeCtx, opts); err != nil && modeCtx.Err() == nil {
			log.Printf("[tunnel] mode %s ended: %v", opts.Mode, err)
		}
	}()
}

func (s *Supervisor) runMode(ctx context.Context, opts Options) error {
	switch opts.Mode {
	case "off", "":
		s.update("LOCAL ONLY", "", "")
		return nil

	case "relay", "custom-worker":
		relayURL := strings.TrimSpace(opts.RelayURL)
		if relayURL == "" {
			if opts.Mode == "relay" {
				relayURL = config.DefaultRelayURL
			} else {
				s.update("ERROR", "", "Custom Worker URL is required")
				return errors.New("custom worker URL is required")
			}
		}
		client := relay.NewClient(relay.Options{
			RelayURL: relayURL,
			Handle:   opts.Handle,
			Secret:   opts.Secret,
			Handler:  opts.Handler,
			OnState: func(state, pubURL, lastErr string) {
				s.update(state, pubURL, lastErr)
			},
		})
		return client.Run(ctx)

	case "devtunnel":
		return s.runDevTunnelLoop(ctx, opts)

	case "quick", "named":
		return s.runCloudflaredLoop(ctx, opts)

	default:
		err := fmt.Errorf("unsupported tunnel mode: %s", opts.Mode)
		s.update("ERROR", "", err.Error())
		return err
	}
}

func (s *Supervisor) runDevTunnelLoop(ctx context.Context, opts Options) error {
	s.update("CONNECTING", "", "")
	bin, err := EnsureDevTunnel(ctx, func(msg string) {
		s.update("INSTALLING CLI", "", msg)
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		s.update("ERROR", "", err.Error())
		return err
	}
	backoff := 3 * time.Second
	for {
		if ctx.Err() != nil {
			return nil
		}
		err := runDevTunnelOnce(ctx, bin, opts.Store, opts.Port,
			func(u string) { s.updateURLOnly(u) },
			func(st, le string) { s.updateStateOnly(st, le) },
		)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil && strings.HasPrefix(err.Error(), "AUTH_REQUIRED:") {
			s.updateStateOnly("AUTH_REQUIRED", devTunnelAuthHint)
			// Pause until user signs in via Card #3 and auto-restart fires.
			<-ctx.Done()
			return nil
		}
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		s.updateStateOnly("RECONNECTING", msg)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}
}

func (s *Supervisor) runCloudflaredLoop(ctx context.Context, opts Options) error {
	initPub := ""
	if opts.Mode == "named" && opts.Hostname != "" {
		initPub = "https://" + opts.Hostname
	}
	s.update("CONNECTING", initPub, "")

	bin, err := EnsureCloudflaredWithProgress(ctx, func(msg string) {
		s.update("INSTALLING CLI", initPub, msg)
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		s.update("ERROR", "", err.Error())
		return err
	}

	backoff := 2 * time.Second
	for {
		if ctx.Err() != nil {
			return nil
		}
		err := s.runCloudflaredOnce(ctx, bin, opts)
		if ctx.Err() != nil {
			return nil
		}
		errMsg := ""
		if err != nil {
			errMsg = err.Error()
		}
		log.Printf("[tunnel] cloudflared exited (%v); restarting in %s", err, backoff)
		if opts.Mode == "named" && opts.Hostname != "" {
			s.update("RECONNECTING", "https://"+opts.Hostname, errMsg)
		} else {
			s.update("RECONNECTING", "", errMsg)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}
}

func (s *Supervisor) runCloudflaredOnce(ctx context.Context, bin string, opts Options) error {
	var args []string
	switch opts.Mode {
	case "quick":
		args = []string{"tunnel", "--url", fmt.Sprintf("http://127.0.0.1:%d", opts.Port), "--no-autoupdate"}
	case "named":
		cfgPath := defaultTunnelConfigPath()
		name := opts.TunnelName
		if name == "" {
			name = config.DefaultTunnelName
		}
		if _, err := os.Stat(cfgPath); err == nil {
			args = []string{"tunnel", "--config", cfgPath, "--no-autoupdate", "run", name}
		} else {
			args = []string{"tunnel", "--no-autoupdate", "run", name}
		}
	default:
		return fmt.Errorf("unsupported cloudflared mode: %s", opts.Mode)
	}

	cmd := exec.CommandContext(ctx, bin, args...)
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
	if opts.Mode == "named" && opts.Hostname != "" {
		s.update("CONNECTED", "https://"+opts.Hostname, "")
	}

	var wg sync.WaitGroup
	scan := func(r io.Reader) {
		defer wg.Done()
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 16*1024), 128*1024)
		for sc.Scan() {
			line := sc.Text()
			if opts.Mode == "quick" {
				if found := ParseTryCloudflareURL(line); found != "" {
					s.update("CONNECTED", found, "")
					log.Printf("[tunnel] Quick tunnel live: %s/mcp", found)
				}
			}
		}
	}
	wg.Add(2)
	go scan(stdout)
	go scan(stderr)

	waitErr := cmd.Wait()
	wg.Wait()
	return waitErr
}

func defaultCloudflaredDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(os.TempDir(), ".cloudflared")
	}
	return filepath.Join(home, ".cloudflared")
}

func defaultTunnelConfigPath() string {
	return filepath.Join(defaultCloudflaredDir(), "helix-mcp.yml")
}

var tunnelNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
var uuidRe = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
var cfLoginURLRe = regexp.MustCompile(`https://dash\.cloudflare\.com/argotunnel[^\s"'<>]*`)

// HasCloudflareCert reports whether ~/.cloudflared/cert.pem exists and is non-empty.
func HasCloudflareCert() bool {
	certPath := filepath.Join(defaultCloudflaredDir(), "cert.pem")
	fi, err := os.Stat(certPath)
	return err == nil && !fi.IsDir() && fi.Size() > 0
}

// CloudflareConfigHasHostname reports whether ~/.cloudflared/helix-mcp.yml configures hostname.
func CloudflareConfigHasHostname(hostname string) bool {
	hostname = strings.TrimSpace(hostname)
	if hostname == "" {
		return false
	}
	b, err := os.ReadFile(defaultTunnelConfigPath())
	if err != nil {
		return false
	}
	want := "hostname: " + hostname
	for _, line := range strings.Split(string(b), "\n") {
		trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "-"))
		if strings.EqualFold(trimmed, want) {
			return true
		}
	}
	return false
}

// CloudflareLoginSnapshot captures the live state of a managed `cloudflared tunnel login` flow.
type CloudflareLoginSnapshot struct {
	State   string `json:"state"`
	URL     string `json:"url,omitempty"`
	Message string `json:"message,omitempty"`
}

// CloudflareLoginManager manages auto-installing cloudflared and browser authorization for named tunnels.
type CloudflareLoginManager struct {
	mu       sync.Mutex
	snap     CloudflareLoginSnapshot
	cancel   context.CancelFunc
	seq      uint64
	onChange func()
}

// NewCloudflareLoginManager constructs a thread-safe CloudflareLoginManager.
func NewCloudflareLoginManager(onChange func()) *CloudflareLoginManager {
	return &CloudflareLoginManager{
		snap:     CloudflareLoginSnapshot{State: "idle"},
		onChange: onChange,
	}
}

// Snapshot returns the current Cloudflare authorization snapshot.
func (m *CloudflareLoginManager) Snapshot() CloudflareLoginSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snap
}

func (m *CloudflareLoginManager) setIfSeq(seq uint64, next CloudflareLoginSnapshot) bool {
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

// Cancel terminates any in-flight Cloudflare authorization process.
func (m *CloudflareLoginManager) Cancel() {
	m.mu.Lock()
	m.seq++
	cancel := m.cancel
	m.cancel = nil
	m.snap = CloudflareLoginSnapshot{State: "idle"}
	cb := m.onChange
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if cb != nil {
		cb()
	}
}

// Start auto-installs cloudflared if missing and launches `cloudflared tunnel login`.
// Pass a long-lived context (e.g. context.Background()), never a short HTTP request context.
func (m *CloudflareLoginManager) Start(parentCtx context.Context, onSuccess func()) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	initState := "starting"
	initMsg := "Starting Cloudflare authorization..."
	if _, err := FindCloudflared(); err != nil {
		initState = "installing"
		initMsg = "Preparing official cloudflared auto-installer..."
	}

	m.mu.Lock()
	prevCancel := m.cancel
	m.seq++
	mySeq := m.seq
	ctx, cancel := context.WithTimeout(parentCtx, 15*time.Minute)
	m.cancel = cancel
	m.snap = CloudflareLoginSnapshot{
		State:   initState,
		Message: initMsg,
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

		bin, err := EnsureCloudflaredWithProgress(ctx, func(msg string) {
			m.setIfSeq(mySeq, CloudflareLoginSnapshot{
				State:   "installing",
				Message: msg,
			})
		})
		if err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				return
			}
			m.setIfSeq(mySeq, CloudflareLoginSnapshot{
				State:   "error",
				Message: err.Error(),
			})
			return
		}

		if !m.setIfSeq(mySeq, CloudflareLoginSnapshot{
			State:   "starting",
			Message: "Requesting Cloudflare authorization link...",
		}) {
			return
		}

		certPath := filepath.Join(defaultCloudflaredDir(), "cert.pem")
		var beforeMod time.Time
		if fi, serr := os.Stat(certPath); serr == nil && !fi.IsDir() {
			beforeMod = fi.ModTime()
		}

		cmd := exec.CommandContext(ctx, bin, "tunnel", "login")
		cmd.WaitDelay = 3 * time.Second
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			m.setIfSeq(mySeq, CloudflareLoginSnapshot{State: "error", Message: err.Error()})
			return
		}
		stderr, err := cmd.StderrPipe()
		if err != nil {
			m.setIfSeq(mySeq, CloudflareLoginSnapshot{State: "error", Message: err.Error()})
			return
		}
		if err := cmd.Start(); err != nil {
			m.setIfSeq(mySeq, CloudflareLoginSnapshot{State: "error", Message: err.Error()})
			return
		}

		var (
			successOnce sync.Once
			succeeded   bool
			succMu      sync.Mutex
			tailMu      sync.Mutex
			tailLines   []string
		)
		markSucceeded := func() {
			successOnce.Do(func() {
				succMu.Lock()
				succeeded = true
				succMu.Unlock()
				if m.setIfSeq(mySeq, CloudflareLoginSnapshot{
					State:   "succeeded",
					Message: "Cloudflare account linked! You can now connect your custom domain.",
				}) && onSuccess != nil {
					onSuccess()
				}
			})
		}

		watchDone := make(chan struct{})
		go func() {
			ticker := time.NewTicker(1 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-watchDone:
					return
				case <-ctx.Done():
					return
				case <-ticker.C:
					fi, serr := os.Stat(certPath)
					if serr == nil && !fi.IsDir() && fi.Size() > 0 && (beforeMod.IsZero() || fi.ModTime().After(beforeMod)) {
						time.Sleep(500 * time.Millisecond)
						markSucceeded()
						return
					}
				}
			}
		}()

		scan := func(r io.Reader, wg *sync.WaitGroup) {
			defer wg.Done()
			sc := bufio.NewScanner(r)
			sc.Buffer(make([]byte, 0, 16*1024), 128*1024)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" {
					continue
				}
				tailMu.Lock()
				tailLines = append(tailLines, line)
				if len(tailLines) > 6 {
					tailLines = tailLines[len(tailLines)-6:]
				}
				tailMu.Unlock()
				if found := cfLoginURLRe.FindString(line); found != "" {
					cleanURL := strings.TrimRight(found, ".,;:)")
					m.setIfSeq(mySeq, CloudflareLoginSnapshot{
						State:   "url_ready",
						URL:     cleanURL,
						Message: "Open Cloudflare to pick your domain and authorize HelixMCP.",
					})
				}
			}
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go scan(stdout, &wg)
		go scan(stderr, &wg)

		waitErr := cmd.Wait()
		close(watchDone)
		wg.Wait()

		succMu.Lock()
		alreadyOK := succeeded
		succMu.Unlock()
		if alreadyOK {
			return
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			return
		}
		if waitErr == nil && HasCloudflareCert() {
			markSucceeded()
			return
		}

		msg := "Cloudflare login did not complete."
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			msg = "Cloudflare authorization timed out. Click the button again to retry."
		} else if waitErr != nil {
			msg = waitErr.Error()
			tailMu.Lock()
			if len(tailLines) > 0 {
				msg = strings.Join(tailLines, " | ")
			}
			tailMu.Unlock()
		}
		m.setIfSeq(mySeq, CloudflareLoginSnapshot{
			State:   "error",
			Message: msg,
		})
	}()
}

// SetupDomain creates/reuses a named Cloudflare tunnel, writes ~/.cloudflared/helix-mcp.yml,
// routes DNS, and saves tunnel_mode="named" + cloudflare_hostname in config.json.
func SetupDomain(store *config.Store, hostname, tunnelName string) error {
	hostname = strings.TrimSpace(hostname)
	if !config.ValidateHostname(hostname) {
		return fmt.Errorf("%w: %q", config.ErrInvalidHostname, hostname)
	}
	if strings.TrimSpace(tunnelName) == "" {
		tunnelName = config.DefaultTunnelName
	}
	if !tunnelNameRe.MatchString(tunnelName) {
		return fmt.Errorf("invalid tunnel name: %q", tunnelName)
	}

	bin, err := EnsureCloudflared(context.Background())
	if err != nil {
		return err
	}

	cfDir := defaultCloudflaredDir()
	certPath := filepath.Join(cfDir, "cert.pem")
	if _, err := os.Stat(certPath); os.IsNotExist(err) {
		return fmt.Errorf("Cloudflare login required first (%s not found). Run:\n  %s tunnel login\nThen re-run:\n  helix-mcp setup-domain %s %s", certPath, bin, hostname, tunnelName)
	}

	cfg, err := store.LoadRawConfig()
	if err != nil {
		return err
	}
	port := cfg.Port
	if port <= 0 {
		port = config.DefaultPort
	}

	var tunnelID string
	out, _ := exec.Command(bin, "tunnel", "list", "--output", "json").Output()
	if len(out) > 0 {
		var list []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if json.Unmarshal(out, &list) == nil {
			for _, item := range list {
				if item.Name == tunnelName && uuidRe.MatchString(item.ID) {
					tunnelID = item.ID
					break
				}
			}
		}
	}
	if tunnelID == "" {
		createOut, cerr := exec.Command(bin, "tunnel", "create", tunnelName).CombinedOutput()
		tunnelID = uuidRe.FindString(string(createOut))
		if cerr != nil && tunnelID == "" {
			return fmt.Errorf("cloudflared tunnel create failed: %w (%s)", cerr, strings.TrimSpace(string(createOut)))
		}
	}
	if tunnelID == "" {
		return errors.New("could not determine Cloudflare tunnel UUID")
	}

	credsPath := filepath.Join(cfDir, tunnelID+".json")
	yml := fmt.Sprintf("tunnel: %s\ncredentials-file: %s\n\ningress:\n  - hostname: %s\n    service: http://127.0.0.1:%d\n  - service: http_status:404\n",
		tunnelID, credsPath, hostname, port)
	if err := os.MkdirAll(cfDir, 0o700); err != nil {
		return err
	}
	ymlPath := defaultTunnelConfigPath()
	if err := config.AtomicWriteFile(ymlPath, []byte(yml), 0o600); err != nil {
		return err
	}

	routeOut, rerr := exec.Command(bin, "tunnel", "route", "dns", "--overwrite-dns", tunnelName, hostname).CombinedOutput()
	if rerr != nil {
		return fmt.Errorf("cloudflared tunnel route dns failed: %w (%s)", rerr, strings.TrimSpace(string(routeOut)))
	}

	cfg.TunnelMode = "named"
	cfg.TunnelName = tunnelName
	cfg.CloudflareHostname = hostname
	return store.SaveConfig(cfg)
}
