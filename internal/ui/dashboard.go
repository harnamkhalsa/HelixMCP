package ui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"helixmcp/internal/config"
	"helixmcp/internal/security"
	"helixmcp/internal/tunnel"
)

const (
	dashboardCSP     = "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'"
	maxAuditTailRead = 256 * 1024 // 256KB tail cap
	maxUIBodyBytes   = 16 * 1024
	dtCacheTTL       = 45 * time.Second
)

// Dashboard serves the loopback-only Local Web Dashboard UI and /api/ui/* JSON API.
type Dashboard struct {
	store     *config.Store
	sup       *tunnel.Supervisor
	port      int
	csrfToken string
	handler   http.Handler

	dtLogin *tunnel.DevTunnelLoginManager
	cfLogin *tunnel.CloudflareLoginManager

	closeOnce sync.Once
	closedCh  chan struct{}

	dtMu        sync.Mutex
	dtCheckedAt time.Time
	dtInstalled bool
	dtLoggedIn  bool
	dtDetail    string
}

// NewDashboard constructs a Dashboard bound to store and supervisor.
func NewDashboard(store *config.Store, sup *tunnel.Supervisor, port int) (*Dashboard, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	d := &Dashboard{
		store:     store,
		sup:       sup,
		port:      port,
		csrfToken: hex.EncodeToString(b),
		closedCh:  make(chan struct{}),
	}
	d.dtLogin = tunnel.NewDevTunnelLoginManager(d.invalidateDevTunnelCache)
	d.cfLogin = tunnel.NewCloudflareLoginManager(nil)
	return d, nil
}

// Close cancels any active background login subprocesses or watcher goroutines.
func (d *Dashboard) Close() {
	d.closeOnce.Do(func() {
		close(d.closedCh)
		if d.dtLogin != nil {
			d.dtLogin.Cancel()
		}
		if d.cfLogin != nil {
			d.cfLogin.Cancel()
		}
	})
}

// SetRootHandler attaches the full local HTTP handler so live tunnel switches into
// relay / custom-worker modes keep routing requests cleanly.
func (d *Dashboard) SetRootHandler(h http.Handler) {
	d.handler = h
}

// CanHandle reports whether path belongs to the local dashboard UI or its API.
func CanHandle(path string) bool {
	return path == "/" || path == "/ui" || strings.HasPrefix(path, "/ui/") || strings.HasPrefix(path, "/api/ui/")
}

// IsLoopbackOnly returns true ONLY when RemoteAddr is loopback AND no proxy/relay headers are present.
func IsLoopbackOnly(r *http.Request) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	for _, hdr := range []string{"X-Helix-Relay", "Cf-Ray", "X-Forwarded-For", "X-Forwarded-Host"} {
		if strings.TrimSpace(r.Header.Get(hdr)) != "" {
			return false
		}
	}
	return true
}

func (d *Dashboard) checkCSRF(r *http.Request) bool {
	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if sfs != "" && sfs != "same-origin" {
		return false
	}
	if orig := strings.TrimSpace(r.Header.Get("Origin")); orig != "" {
		u, err := url.Parse(orig)
		if err != nil || u.Scheme != "http" {
			return false
		}
		hn := strings.ToLower(u.Hostname())
		if hn != "127.0.0.1" && hn != "localhost" && hn != "::1" {
			return false
		}
	}
	got := strings.TrimSpace(r.Header.Get("X-Helix-CSRF"))
	if got == "" || len(got) != len(d.csrfToken) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(d.csrfToken)) == 1
}

// ServeHTTP handles dashboard HTML and /api/ui/* requests with strict loopback & CSRF gates.
func (d *Dashboard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Cache-Control", "no-store")

	if !IsLoopbackOnly(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":   "LOOPBACK_ONLY",
			"message": "HelixMCP dashboard is accessible strictly from local loopback (127.0.0.1).",
		})
		return
	}

	p := r.URL.Path
	switch {
	case p == "/" || p == "/ui" || strings.HasPrefix(p, "/ui/"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		w.Header().Set("Content-Security-Policy", dashboardCSP)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		html := strings.ReplaceAll(dashboardHTML, "__HELIX_CSRF_TOKEN__", d.csrfToken)
		_, _ = io.WriteString(w, html)

	case p == "/api/ui/state":
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		d.handleState(w, r)

	case p == "/api/ui/token":
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if !d.checkCSRF(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "CSRF_INVALID", "message": "Missing or invalid X-Helix-CSRF token"})
			return
		}
		tok, err := d.store.ReadMasterToken()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "token_unavailable", "message": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"token": tok})

	case p == "/api/ui/token/rotate":
		d.requirePostCSRF(w, r, d.handleRotateToken)

	case p == "/api/ui/revoke-all":
		d.requirePostCSRF(w, r, d.handleRevokeAll)

	case p == "/api/ui/mode":
		d.requirePostCSRF(w, r, d.handleModeSwitch)

	case p == "/api/ui/permissions":
		d.requirePostCSRF(w, r, d.handlePermissions)

	case p == "/api/ui/devtunnel/login":
		d.requirePostCSRF(w, r, d.handleDevTunnelLogin)

	case p == "/api/ui/devtunnel/logout":
		d.requirePostCSRF(w, r, d.handleDevTunnelLogout)

	case p == "/api/ui/cloudflare/login":
		d.requirePostCSRF(w, r, d.handleCloudflareLogin)

	case p == "/api/ui/projects/add":
		d.requirePostCSRF(w, r, d.handleProjectAdd)

	case p == "/api/ui/projects/remove":
		d.requirePostCSRF(w, r, d.handleProjectRemove)

	case p == "/api/ui/vscode/toggle":
		d.requirePostCSRF(w, r, d.handleVSCodeToggle)

	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	}
}

func (d *Dashboard) requirePostCSRF(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	if !d.checkCSRF(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "CSRF_INVALID", "message": "Missing or invalid X-Helix-CSRF token"})
		return
	}
	next(w, r)
}

func (d *Dashboard) invalidateDevTunnelCache() {
	d.dtMu.Lock()
	d.dtCheckedAt = time.Time{}
	d.dtMu.Unlock()
}

func (d *Dashboard) cachedDevTunnelStatus(ctx context.Context) (bool, bool, string) {
	d.dtMu.Lock()
	if !d.dtCheckedAt.IsZero() && time.Since(d.dtCheckedAt) < dtCacheTTL {
		inst, logIn, det := d.dtInstalled, d.dtLoggedIn, d.dtDetail
		d.dtMu.Unlock()
		return inst, logIn, det
	}
	d.dtMu.Unlock()

	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	inst, logIn, det := tunnel.DevTunnelStatus(cctx)

	d.dtMu.Lock()
	d.dtCheckedAt = time.Now()
	d.dtInstalled = inst
	d.dtLoggedIn = logIn
	d.dtDetail = det
	d.dtMu.Unlock()
	return inst, logIn, det
}

func (d *Dashboard) onDevTunnelLoginSuccess() {
	d.invalidateDevTunnelCache()
	cfg, err := d.store.LoadRawConfig()
	if err != nil {
		return
	}
	cfg.TunnelMode = "devtunnel"
	_ = d.store.SaveConfig(cfg)
	if d.sup != nil {
		d.sup.Restart(tunnel.Options{
			Mode:       "devtunnel",
			Port:       d.port,
			TunnelName: cfg.TunnelName,
			Hostname:   cfg.CloudflareHostname,
			RelayURL:   cfg.RelayURL,
			Handle:     cfg.RelayHandle,
			Secret:     cfg.RelaySecret,
			Store:      d.store,
			Handler:    d.handler,
		})
	}
}

func (d *Dashboard) onCloudflareLoginSuccess() {
	cfg, err := d.store.LoadRawConfig()
	if err != nil || cfg.TunnelMode != "named" || !config.ValidateHostname(cfg.CloudflareHostname) {
		return
	}
	if !tunnel.CloudflareConfigHasHostname(cfg.CloudflareHostname) {
		if err := tunnel.SetupDomain(d.store, cfg.CloudflareHostname, cfg.TunnelName); err != nil {
			return
		}
		if updated, rerr := d.store.LoadRawConfig(); rerr == nil {
			cfg = updated
		}
	}
	if d.sup != nil {
		d.sup.Restart(tunnel.Options{
			Mode:       "named",
			Port:       d.port,
			TunnelName: cfg.TunnelName,
			Hostname:   cfg.CloudflareHostname,
			RelayURL:   cfg.RelayURL,
			Handle:     cfg.RelayHandle,
			Secret:     cfg.RelaySecret,
			Store:      d.store,
			Handler:    d.handler,
		})
	}
}

func (d *Dashboard) waitForDevTunnelLogin(maxWait time.Duration) tunnel.DevTunnelLoginSnapshot {
	deadline := time.Now().Add(maxWait)
	for {
		snap := d.dtLogin.Snapshot()
		if snap.State == "code_ready" || snap.State == "succeeded" || snap.State == "error" || time.Now().After(deadline) {
			return snap
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (d *Dashboard) waitForCloudflareLogin(maxWait time.Duration) tunnel.CloudflareLoginSnapshot {
	deadline := time.Now().Add(maxWait)
	for {
		snap := d.cfLogin.Snapshot()
		if snap.State == "url_ready" || snap.State == "succeeded" || snap.State == "error" || time.Now().After(deadline) {
			return snap
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (d *Dashboard) autoStartDevTunnelLoginAfterInstall() {
	go func() {
		deadline := time.Now().Add(12 * time.Minute)
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-d.closedCh:
				return
			case <-ticker.C:
				if time.Now().After(deadline) || d.sup == nil {
					return
				}
				snap := d.sup.Snapshot()
				if snap.Mode != "devtunnel" {
					return
				}
				switch snap.State {
				case "AUTH_REQUIRED":
					cur := d.dtLogin.Snapshot().State
					if cur == "idle" || cur == "error" || cur == "succeeded" {
						d.dtLogin.Start(context.Background(), "github", d.onDevTunnelLoginSuccess)
					}
					return
				case "CONNECTED", "ERROR", "LOCAL ONLY":
					return
				}
			}
		}
	}()
}

func maskToken(raw string) string {
	if len(raw) < 10 {
		return "hx_••••••••"
	}
	return raw[:3] + "••••••••••••" + raw[len(raw)-4:]
}

type uiProject struct {
	Slug   string `json:"slug"`
	Path   string `json:"path"`
	Source string `json:"source"`
}

func (d *Dashboard) handleState(w http.ResponseWriter, r *http.Request) {
	rawCfg, err := d.store.LoadRawConfig()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "config_error", "message": err.Error()})
		return
	}
	mergedCfg, _ := d.store.LoadConfig()
	auth, _ := d.store.LoadAuth()
	oauthSt, _ := d.store.LoadOAuth()

	activeGrants := 0
	for _, g := range auth.Grants {
		if !g.Revoked {
			activeGrants++
		}
	}

	manualPaths := make(map[string]bool, len(rawCfg.AllowedProjects))
	for _, p := range rawCfg.AllowedProjects {
		manualPaths[p.Path] = true
	}
	projects := make([]uiProject, 0, len(mergedCfg.AllowedProjects))
	for _, p := range mergedCfg.AllowedProjects {
		src := "vscode"
		if manualPaths[p.Path] {
			src = "manual"
		}
		projects = append(projects, uiProject{Slug: p.Slug, Path: p.Path, Source: src})
	}

	autoVSCode := true
	if rawCfg.AutoVSCode != nil {
		autoVSCode = *rawCfg.AutoVSCode
	}
	vsc := d.store.InspectVSCodeEditor(security.IsSensitivePath)

	snap := tunnel.Snapshot{Mode: rawCfg.TunnelMode, State: "LOCAL ONLY"}
	if d.sup != nil {
		snap = d.sup.Snapshot()
	}
	mcpEP := "http://127.0.0.1:" + itoa(d.port) + "/mcp"
	if snap.PublicURL != "" {
		mcpEP = strings.TrimRight(snap.PublicURL, "/") + "/mcp"
	}

	tok, _ := d.store.ReadMasterToken()
	relayURL := rawCfg.RelayURL
	if relayURL == "" {
		relayURL = config.DefaultRelayURL
	}

	dtLoginSnap := d.dtLogin.Snapshot()
	var dtInstalled, dtLoggedIn bool
	var dtDetail string
	if dtLoginSnap.State == "installing" {
		dtInstalled = false
		dtLoggedIn = false
		dtDetail = dtLoginSnap.Message
	} else {
		dtInstalled, dtLoggedIn, dtDetail = d.cachedDevTunnelStatus(r.Context())
	}

	perms, effCmdMode := rawCfg.EffectivePermissions("")

	writeJSON(w, http.StatusOK, map[string]any{
		"version":               config.Version,
		"os_arch":               runtime.GOOS + "/" + runtime.GOARCH,
		"port":                  d.port,
		"cmd_mode":              effCmdMode,
		"permissions":           perms,
		"tunnel_mode":           snap.Mode,
		"tunnel_state":          snap.State,
		"public_url":            snap.PublicURL,
		"mcp_endpoint":          mcpEP,
		"last_error":            snap.LastError,
		"relay_url":             relayURL,
		"relay_handle":          rawCfg.RelayHandle,
		"cloudflare_hostname":   rawCfg.CloudflareHostname,
		"cloudflare_cert_ready": tunnel.HasCloudflareCert(),
		"cloudflare_login":      d.cfLogin.Snapshot(),
		"tunnel_name":           rawCfg.TunnelName,
		"devtunnel_id":          rawCfg.DevTunnelID,
		"devtunnel_installed":   dtInstalled,
		"devtunnel_logged_in":   dtLoggedIn,
		"devtunnel_status":      dtDetail,
		"devtunnel_login":       dtLoginSnap,
		"master_token_preview":  maskToken(tok),
		"auto_vscode":           autoVSCode,
		"vscode_active":         vsc,
		"projects":              projects,
		"oauth_clients_count":   len(oauthSt.Clients),
		"active_grants_count":   activeGrants,
		"audit_recent":          readRecentAudit(d.store.AuditPath(), 25),
	})
}

func (d *Dashboard) handleDevTunnelLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Provider string `json:"provider"`
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, maxUIBodyBytes))
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json", "message": "Malformed JSON payload"})
			return
		}
	}
	provider := strings.ToLower(strings.TrimSpace(in.Provider))
	if provider == "" {
		provider = "github"
	}
	if provider != "github" && provider != "microsoft" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_provider", "message": "Provider must be 'github' or 'microsoft'"})
		return
	}

	d.dtLogin.Start(context.Background(), provider, d.onDevTunnelLoginSuccess)
	snap := d.waitForDevTunnelLogin(1500 * time.Millisecond)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"login": snap,
	})
}

func (d *Dashboard) handleDevTunnelLogout(w http.ResponseWriter, r *http.Request) {
	if err := d.dtLogin.Logout(r.Context()); err != nil {
		d.invalidateDevTunnelCache()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "logout_failed", "message": err.Error()})
		return
	}
	d.invalidateDevTunnelCache()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (d *Dashboard) handleCloudflareLogin(w http.ResponseWriter, _ *http.Request) {
	d.cfLogin.Start(context.Background(), d.onCloudflareLoginSuccess)
	snap := d.waitForCloudflareLogin(1500 * time.Millisecond)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                    true,
		"login":                 snap,
		"cloudflare_cert_ready": tunnel.HasCloudflareCert(),
	})
}

func (d *Dashboard) handleRotateToken(w http.ResponseWriter, _ *http.Request) {
	tok, revoked, err := d.store.RotateMasterToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "rotate_failed", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "revoked": revoked})
}

func (d *Dashboard) handleRevokeAll(w http.ResponseWriter, _ *http.Request) {
	revoked, err := d.store.RevokeAllGrants()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "revoke_failed", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": revoked})
}

func (d *Dashboard) handleModeSwitch(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Mode               string `json:"mode"`
		RelayURL           string `json:"relay_url"`
		RelayHandle        string `json:"relay_handle"`
		CloudflareHostname string `json:"cloudflare_hostname"`
		TunnelName         string `json:"tunnel_name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxUIBodyBytes)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json", "message": "Malformed JSON payload"})
		return
	}
	mode := strings.TrimSpace(in.Mode)
	if err := config.ValidateTunnelMode(mode); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_mode", "message": err.Error()})
		return
	}

	cfg, err := d.store.LoadRawConfig()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "config_error", "message": err.Error()})
		return
	}

	cfg.TunnelMode = mode

	switch mode {
	case "relay", "custom-worker":
		rawURL := strings.TrimRight(strings.TrimSpace(in.RelayURL), "/")
		if rawURL == "" {
			if mode == "relay" {
				rawURL = config.DefaultRelayURL
			} else {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_relay_url", "message": "Enter your Cloudflare Worker URL (https://...workers.dev)"})
				return
			}
		}
		if !config.ValidateRelayURL(rawURL) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_relay_url", "message": config.ErrInvalidRelayURL.Error()})
			return
		}
		cfg.RelayURL = rawURL

		handle := strings.ToLower(strings.TrimSpace(in.RelayHandle))
		if handle == "" {
			if cfg.RelayHandle != "" {
				handle = cfg.RelayHandle
			} else {
				h, herr := config.GenerateRelayHandle()
				if herr != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "handle_gen_failed"})
					return
				}
				handle = h
			}
		}
		if !config.ValidateRelayHandle(handle) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_handle", "message": config.ErrInvalidRelayHandle.Error()})
			return
		}
		cfg.RelayHandle = handle
		if strings.TrimSpace(cfg.RelaySecret) == "" {
			sec, serr := config.GenerateRelaySecret()
			if serr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "secret_gen_failed"})
				return
			}
			cfg.RelaySecret = sec
		}

	case "named":
		hn := strings.TrimSpace(in.CloudflareHostname)
		if !config.ValidateHostname(hn) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_hostname", "message": "Enter a valid bare hostname (e.g. mcp.yourdomain.com)"})
			return
		}
		cfg.CloudflareHostname = hn
		if tn := strings.TrimSpace(in.TunnelName); tn != "" {
			cfg.TunnelName = tn
		}
		if !tunnel.HasCloudflareCert() {
			if err := d.store.SaveConfig(cfg); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "save_failed", "message": err.Error()})
				return
			}
			d.cfLogin.Start(context.Background(), d.onCloudflareLoginSuccess)
			cfSnap := d.waitForCloudflareLogin(1200 * time.Millisecond)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":                    true,
				"tunnel_mode":           cfg.TunnelMode,
				"cloudflare_hostname":   cfg.CloudflareHostname,
				"cloudflare_cert_ready": false,
				"cloudflare_login":      cfSnap,
				"auth_required":         true,
				"message":               "Step 1: Click 'Open Cloudflare Authorization Page' in Card #5 to link your Cloudflare account.",
			})
			return
		}
		if !tunnel.CloudflareConfigHasHostname(hn) {
			if err := tunnel.SetupDomain(d.store, hn, cfg.TunnelName); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "setup_domain_failed", "message": err.Error()})
				return
			}
			if updated, uerr := d.store.LoadRawConfig(); uerr == nil {
				cfg = updated
			}
		}
	}

	if err := d.store.SaveConfig(cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "save_failed", "message": err.Error()})
		return
	}

	if d.sup != nil {
		d.sup.Restart(tunnel.Options{
			Mode:       cfg.TunnelMode,
			Port:       d.port,
			TunnelName: cfg.TunnelName,
			Hostname:   cfg.CloudflareHostname,
			RelayURL:   cfg.RelayURL,
			Handle:     cfg.RelayHandle,
			Secret:     cfg.RelaySecret,
			Store:      d.store,
			Handler:    d.handler,
		})
	}

	resp := map[string]any{
		"ok":                  true,
		"tunnel_mode":         cfg.TunnelMode,
		"relay_url":           cfg.RelayURL,
		"relay_handle":        cfg.RelayHandle,
		"cloudflare_hostname": cfg.CloudflareHostname,
	}

	if mode == "devtunnel" {
		if _, err := tunnel.FindDevTunnel(); err == nil {
			d.invalidateDevTunnelCache()
			_, loggedIn, _ := d.cachedDevTunnelStatus(r.Context())
			if !loggedIn {
				cur := d.dtLogin.Snapshot().State
				if cur == "idle" || cur == "error" || cur == "succeeded" {
					d.dtLogin.Start(context.Background(), "github", d.onDevTunnelLoginSuccess)
				}
				resp["devtunnel_login"] = d.waitForDevTunnelLogin(1200 * time.Millisecond)
			}
		} else {
			d.autoStartDevTunnelLoginAfterInstall()
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

func (d *Dashboard) handleProjectAdd(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxUIBodyBytes)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	p, err := d.store.AddProject(in.Path)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "add_failed", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (d *Dashboard) handleProjectRemove(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Target string `json:"target"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxUIBodyBytes)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	p, err := d.store.RemoveProject(in.Target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "remove_failed", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (d *Dashboard) handlePermissions(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Preset          string `json:"preset"`
		CmdMode         string `json:"cmd_mode"`
		AllowRead       *bool  `json:"allow_read"`
		AllowWrite      *bool  `json:"allow_write"`
		AllowDelete     *bool  `json:"allow_delete"`
		AllowGitWrite   *bool  `json:"allow_git_write"`
		AllowEnvFiles   *bool  `json:"allow_env_files"`
		AllowAllFolders *bool  `json:"allow_all_folders"`
		PreApproveEdits *bool  `json:"pre_approve_edits"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxUIBodyBytes)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json", "message": "Malformed JSON payload"})
		return
	}
	cfg, err := d.store.LoadRawConfig()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "config_error", "message": err.Error()})
		return
	}

	hasExplicit := in.CmdMode != "" || in.AllowRead != nil || in.AllowWrite != nil ||
		in.AllowDelete != nil || in.AllowGitWrite != nil || in.AllowEnvFiles != nil ||
		in.AllowAllFolders != nil || in.PreApproveEdits != nil

	var perms config.PermissionsConfig
	var cmdMode string

	if strings.TrimSpace(in.Preset) != "" && !hasExplicit {
		var perr error
		perms, cmdMode, perr = config.PresetPermissions(in.Preset)
		if perr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_preset", "message": perr.Error()})
			return
		}
	} else {
		perms, cmdMode = cfg.EffectivePermissions("")
		if strings.TrimSpace(in.CmdMode) != "" {
			mode := strings.TrimSpace(in.CmdMode)
			if err := config.ValidateCmdMode(mode); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_cmd_mode", "message": err.Error()})
				return
			}
			cmdMode = mode
		}
		if in.AllowRead != nil {
			perms.AllowRead = *in.AllowRead
		}
		if in.AllowWrite != nil {
			perms.AllowWrite = *in.AllowWrite
		}
		if in.AllowDelete != nil {
			perms.AllowDelete = *in.AllowDelete
		}
		if in.AllowGitWrite != nil {
			perms.AllowGitWrite = *in.AllowGitWrite
		}
		if in.AllowEnvFiles != nil {
			perms.AllowEnvFiles = *in.AllowEnvFiles
		}
		if in.AllowAllFolders != nil {
			perms.AllowAllFolders = *in.AllowAllFolders
		}
		if in.PreApproveEdits != nil {
			perms.PreApproveEdits = *in.PreApproveEdits
		}
		cfg.CmdMode = cmdMode
		cfg.Permissions = &perms
		perms, cmdMode = cfg.EffectivePermissions("")
	}

	cfg.CmdMode = cmdMode
	cfg.Permissions = &perms
	if err := d.store.SaveConfig(cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "save_failed", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"cmd_mode":    cmdMode,
		"permissions": perms,
	})
}

func (d *Dashboard) handleVSCodeToggle(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxUIBodyBytes)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	cfg, err := d.store.LoadRawConfig()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "config_error", "message": err.Error()})
		return
	}
	val := in.Enabled
	cfg.AutoVSCode = &val
	if err := d.store.SaveConfig(cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "save_failed", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"auto_vscode": val})
}

func readRecentAudit(path string, limit int) []security.AuditEntry {
	f, err := os.Open(path)
	if err != nil {
		return []security.AuditEntry{}
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return []security.AuditEntry{}
	}
	start := int64(0)
	if fi.Size() > maxAuditTailRead {
		start = fi.Size() - maxAuditTailRead
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return []security.AuditEntry{}
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxAuditTailRead))
	if err != nil {
		return []security.AuditEntry{}
	}
	lines := bytes.Split(raw, []byte{'\n'})
	if start > 0 && len(lines) > 0 {
		lines = lines[1:] // drop possibly truncated first line
	}
	out := make([]security.AuditEntry, 0, limit)
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) == 0 {
			continue
		}
		var e security.AuditEntry
		if json.Unmarshal(line, &e) == nil {
			out = append(out, e)
		}
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

const dashboardHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="helix-csrf" content="__HELIX_CSRF_TOKEN__">
<title>HelixMCP v2.2 — Local Dashboard</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #080d16;
    --card: #101725;
    --card2: #0c121e;
    --border: #202d44;
    --text: #e8eef7;
    --muted: #8ea0ba;
    --accent: #3b82f6;
    --accent-hover: #2563eb;
    --ok: #10b981;
    --warn: #f59e0b;
    --err: #ef4444;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; background: radial-gradient(900px 420px at 50% -120px, rgba(37,99,235,0.22), transparent 65%), var(--bg); color: var(--text); font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; line-height: 1.55; overflow-x: hidden; min-height: 100vh; }
  .wrap { max-width: 1200px; margin: 0 auto; padding: 28px 20px 56px; }
  header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 14px; margin-bottom: 24px; }
  .brand { display: flex; align-items: center; gap: 12px; }
  .logo { width: 38px; height: 38px; border-radius: 11px; background: linear-gradient(135deg, #2563eb, #06b6d4); display: grid; place-items: center; font-weight: 800; font-size: 16px; color: #fff; flex-shrink: 0; box-shadow: 0 8px 24px rgba(37,99,235,.35); }
  h1 { font-size: 21px; margin: 0; letter-spacing: -0.015em; }
  .sub { font-size: 12.5px; color: var(--muted); }
  .pill { display: inline-flex; align-items: center; gap: 7px; padding: 6px 13px; border-radius: 999px; font-size: 11.5px; font-weight: 700; letter-spacing: 0.05em; text-transform: uppercase; border: 1px solid var(--border); background: #141d2e; color: #cbd5e1; white-space: nowrap; }
  .dot { width: 8px; height: 8px; border-radius: 999px; background: #64748b; }
  .pill.connected { border-color: rgba(16,185,129,.45); background: rgba(16,185,129,.12); color: #6ee7b7; }
  .pill.connected .dot { background: var(--ok); box-shadow: 0 0 8px var(--ok); }
  .pill.connecting, .pill.reconnecting { border-color: rgba(245,158,11,.45); background: rgba(245,158,11,.12); color: #fcd34d; }
  .pill.connecting .dot, .pill.reconnecting .dot { background: var(--warn); }
  .pill.installing_cli { border-color: rgba(59,130,246,.55); background: rgba(59,130,246,.14); color: #93c5fd; }
  .pill.installing_cli .dot { background: var(--accent); box-shadow: 0 0 8px var(--accent); animation: helix-pulse 1.1s ease-in-out infinite; }
  .pill.auth_required { border-color: rgba(245,158,11,.5); background: rgba(245,158,11,.12); color: #fcd34d; }
  .pill.auth_required .dot { background: var(--warn); }
  .pill.error, .pill.handle_taken { border-color: rgba(239,68,68,.5); background: rgba(239,68,68,.12); color: #fca5a5; }
  .pill.error .dot, .pill.handle_taken .dot { background: var(--err); }
  @keyframes helix-pulse { 0%, 100% { opacity: 1; transform: scale(1); } 50% { opacity: .45; transform: scale(.82); } }
  .grid { display: grid; grid-template-columns: 1fr; gap: 20px; align-items: start; }
  @media (min-width: 900px) { .grid-2 { grid-template-columns: 1.12fr 0.88fr; } }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 16px; padding: 22px; min-width: 0; box-shadow: 0 12px 32px rgba(0,0,0,.24); }
  .hero { background: linear-gradient(180deg, #131f35 0%, #0e1524 100%); border-color: #293e63; margin-bottom: 22px; padding: 24px; }
  .card h2 { margin: 0 0 16px; font-size: 13px; text-transform: uppercase; letter-spacing: 0.08em; color: #9db2ce; }
  .hero-row { display: grid; grid-template-columns: 1fr; gap: 18px; }
  @media (min-width: 760px) { .hero-row { grid-template-columns: 1.35fr 1fr; } }
  .field-box { background: var(--card2); border: 1px solid var(--border); border-radius: 12px; padding: 16px; min-width: 0; }
  .field-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13.5px; word-break: break-all; color: #f1f5f9; padding: 4px 0; }
  .btn-row { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
  button, a.btn { display: inline-flex; align-items: center; justify-content: center; gap: 6px; border: 1px solid var(--border); background: #182338; color: var(--text); padding: 9px 13px; border-radius: 9px; font-size: 12.5px; font-weight: 600; cursor: pointer; text-decoration: none; transition: background .15s, border-color .15s, transform .1s; }
  button:hover, a.btn:hover { background: #223250; border-color: #3b588a; }
  button.primary, a.btn.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
  button.primary:hover, a.btn.primary:hover { background: var(--accent-hover); }
  button.danger { background: rgba(239,68,68,.14); border-color: rgba(239,68,68,.5); color: #fecaca; }
  button.danger:hover { background: rgba(239,68,68,.26); }
  button.ghost { background: transparent; border-color: #293852; color: #9db2ce; }
  button.ghost:hover { background: #1a263b; color: #e2e8f0; }
  button.sm, a.btn.sm { padding: 7px 12px; font-size: 12px; }
  .err-banner { margin-top: 14px; background: rgba(239,68,68,.12); border: 1px solid rgba(239,68,68,.45); color: #fecaca; border-radius: 10px; padding: 10px 14px; font-size: 12.5px; display: none; word-break: break-word; }
  .err-banner.info { background: rgba(59,130,246,.14); border-color: rgba(59,130,246,.5); color: #bfdbfe; }
  .err-banner.warn { background: rgba(245,158,11,.13); border-color: rgba(245,158,11,.48); color: #fde68a; }
  .modes { display: grid; grid-template-columns: 1fr; gap: 11px; }
  .mode-card { border: 1px solid var(--border); background: var(--card2); border-radius: 12px; padding: 14px 16px; transition: border-color .15s, background .15s; cursor: pointer; }
  .mode-card:hover { border-color: #31476e; }
  .mode-card.active { border-color: #10b981; background: #0f1d2e; box-shadow: 0 0 0 1px rgba(16,185,129,.28) inset; }
  .mode-card.expanded { border-color: #3b82f6; background: #101b30; cursor: default; }
  .mode-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
  .mode-title { font-weight: 700; font-size: 14px; display: flex; align-items: center; gap: 8px; }
  .mode-desc { font-size: 12.5px; color: var(--muted); margin: 5px 0 0; }
  .mode-body { display: none; margin-top: 12px; padding-top: 12px; border-top: 1px solid #1d2a42; }
  .mode-card.expanded .mode-body { display: block; }
  .mode-badge { font-size: 10.5px; padding: 3px 9px; border-radius: 999px; background: #1a2942; color: #93c5fd; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 600; }
  .mode-card.active .mode-badge { background: rgba(16,185,129,.16); color: #6ee7b7; }
  .login-box { display: none; margin-top: 12px; padding: 14px; border-radius: 11px; border: 1px solid #2b4470; background: #09111f; }
  .login-box.show { display: block; }
  .login-box.ok { border-color: rgba(16,185,129,.48); background: rgba(16,185,129,.08); }
  .login-box.err { border-color: rgba(239,68,68,.5); background: rgba(239,68,68,.09); }
  .login-title { font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #93c5fd; margin-bottom: 6px; }
  .login-box.ok .login-title { color: #6ee7b7; }
  .login-box.err .login-title { color: #fca5a5; }
  .login-msg { font-size: 12.5px; color: #cbd5e1; word-break: break-word; }
  .device-code { margin: 10px 0 8px; padding: 12px 14px; border-radius: 10px; border: 1px dashed #3b82f6; background: #060b14; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 26px; font-weight: 800; letter-spacing: 0.14em; color: #f8fafc; text-align: center; user-select: all; word-break: break-all; }
  .progress-track { width: 100%; height: 8px; border-radius: 999px; background: #172338; overflow: hidden; margin: 10px 0 6px; }
  .progress-fill { height: 100%; width: 22%; border-radius: 999px; background: linear-gradient(90deg, #3b82f6, #06b6d4); transition: width .35s ease; }
  .progress-fill.indeterminate { width: 42%; animation: helix-slide 1.2s ease-in-out infinite; }
  @keyframes helix-slide { 0% { transform: translateX(-80%); } 100% { transform: translateX(260%); } }
  .helper-note { font-size: 12px; color: var(--muted); margin-top: 8px; }
  .cf-pill { display: inline-block; font-size: 11.5px; font-weight: 600; padding: 2px 9px; border-radius: 999px; margin-bottom: 10px; }
  .cf-pill.ok { background: rgba(16,185,129,.15); color: #6ee7b7; border: 1px solid rgba(16,185,129,.4); }
  .cf-pill.warn { background: rgba(245,158,11,.14); color: #fcd34d; border: 1px solid rgba(245,158,11,.42); }
  .inputs { display: grid; grid-template-columns: 1fr; gap: 10px; margin-bottom: 12px; }
  .input-lbl { font-size: 11px; color: var(--muted); margin-bottom: 4px; display: block; font-weight: 600; }
  input[type=text] { width: 100%; min-width: 0; background: #070b13; border: 1px solid #2b3a55; border-radius: 9px; color: #f8fafc; padding: 10px 12px; font-size: 13px; font-family: ui-monospace, SFMono-Regular, monospace; }
  input[type=text]:focus { outline: none; border-color: var(--accent); }
  .proj-item { display: flex; align-items: center; justify-content: space-between; gap: 8px; background: var(--card2); border: 1px solid var(--border); border-radius: 9px; padding: 9px 11px; margin-bottom: 8px; min-width: 0; }
  .proj-info { min-width: 0; flex: 1; }
  .proj-slug { font-size: 12.5px; font-weight: 700; color: #a7f3d0; }
  .proj-path { font-size: 11.5px; color: var(--muted); word-break: break-all; font-family: ui-monospace, SFMono-Regular, monospace; }
  .toggle-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 10px 12px; background: var(--card2); border: 1px solid var(--border); border-radius: 9px; margin-bottom: 10px; font-size: 12.5px; }
  .add-row { display: flex; gap: 8px; margin-top: 10px; }
  .audit-wrap { max-height: 290px; overflow-y: auto; border: 1px solid var(--border); border-radius: 9px; background: var(--card2); margin-top: 12px; }
  .audit-row { display: grid; grid-template-columns: auto 1fr auto; gap: 8px; padding: 7px 10px; border-bottom: 1px solid #182235; font-size: 11.5px; align-items: baseline; }
  .audit-row:last-child { border-bottom: 0; }
  .a-ok { color: #6ee7b7; font-weight: 700; }
  .a-deny { color: #fca5a5; font-weight: 700; }
  .a-tool { color: #e2e8f0; font-family: ui-monospace, SFMono-Regular, monospace; word-break: break-all; }
  .a-time { color: var(--muted); font-size: 10.5px; white-space: nowrap; }
  .perm-card { margin-bottom: 22px; }
  .perm-top { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 14px; }
  .perm-top h2 { margin: 0; }
  .preset-bar { display: flex; flex-wrap: wrap; gap: 8px; }
  .preset-btn { padding: 8px 13px; border-radius: 9px; border: 1px solid var(--border); background: var(--card2); color: #cbd5e1; font-size: 12px; font-weight: 700; cursor: pointer; }
  .preset-btn:hover { border-color: #3b82f6; color: #fff; }
  .preset-btn.active { background: rgba(59,130,246,.2); border-color: #3b82f6; color: #dbeafe; box-shadow: 0 0 0 1px rgba(59,130,246,.35) inset; }
  .preset-btn.full.active { background: rgba(16,185,129,.18); border-color: #10b981; color: #a7f3d0; box-shadow: 0 0 0 1px rgba(16,185,129,.35) inset; }
  .seg-wrap { margin-bottom: 14px; }
  .seg-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin-bottom: 7px; font-weight: 600; }
  .seg { display: grid; grid-template-columns: 1fr; gap: 6px; background: var(--card2); border: 1px solid var(--border); border-radius: 11px; padding: 5px; }
  @media (min-width: 720px) { .seg { grid-template-columns: repeat(3, 1fr); } }
  .seg-btn { border: 1px solid transparent; background: transparent; color: #9db2ce; padding: 9px 10px; border-radius: 8px; font-size: 12px; font-weight: 600; cursor: pointer; text-align: center; }
  .seg-btn:hover { background: #162238; color: #f1f5f9; }
  .seg-btn.active { background: #1d3257; border-color: #3b82f6; color: #ffffff; }
  .perm-grid { display: grid; grid-template-columns: 1fr; gap: 9px; }
  @media (min-width: 760px) { .perm-grid { grid-template-columns: repeat(2, 1fr); } }
  .perm-toggle { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 13px; background: var(--card2); border: 1px solid var(--border); border-radius: 10px; font-size: 12.5px; cursor: pointer; }
  .perm-toggle:hover { border-color: #31476e; }
  .perm-toggle input[type=checkbox] { width: 18px; height: 18px; accent-color: #10b981; cursor: pointer; flex-shrink: 0; }
  .toast { position: fixed; bottom: 18px; right: 18px; background: #1e293b; border: 1px solid #3b82f6; color: #f8fafc; padding: 10px 14px; border-radius: 10px; font-size: 12.5px; font-weight: 600; opacity: 0; pointer-events: none; transition: opacity .2s; z-index: 99; }
  .toast.show { opacity: 1; }
  code { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 11.5px; color: #93c5fd; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="logo">H</div>
      <div>
        <h1>HelixMCP <span id="ver" class="sub">v2.2.0</span></h1>
        <div class="sub">Loopback-only local control panel — blocked on all public tunnels</div>
      </div>
    </div>
    <div id="statusPill" class="pill"><span class="dot"></span><span id="statusText">LOADING</span></div>
  </header>

  <section class="card hero">
    <div class="hero-row">
      <div class="field-box">
        <div class="field-label"><span>Universal MCP Endpoint (Claude · ChatGPT · Gemini · Cursor · CLI)</span><span id="modeBadge" class="mode-badge">—</span></div>
        <div id="mcpUrl" class="mono">http://127.0.0.1:39400/mcp</div>
        <div class="btn-row">
          <button id="copyUrlBtn" class="primary">Copy URL</button>
          <button id="copyJsonBtn">Copy CLI / Cursor JSON</button>
          <a class="btn" href="https://claude.ai" target="_blank" rel="noopener noreferrer">Claude</a>
          <a class="btn" href="https://chatgpt.com" target="_blank" rel="noopener noreferrer">ChatGPT</a>
          <a class="btn" href="https://gemini.google.com/devmode" target="_blank" rel="noopener noreferrer">Gemini</a>
        </div>
      </div>
      <div class="field-box">
        <div class="field-label"><span>Master Token (hx_...)</span><span id="grantsCount" class="sub">0 sessions</span></div>
        <div id="tokenVal" class="mono">hx_••••••••••••</div>
        <div class="btn-row">
          <button id="toggleTokenBtn">Show</button>
          <button id="copyTokenBtn">Copy Token</button>
          <button id="rotateTokenBtn">Rotate Token</button>
        </div>
      </div>
    </div>
    <div id="errBanner" class="err-banner"></div>
  </section>

  <section class="card perm-card">
    <div class="perm-top">
      <h2>Permissions &amp; AI Capabilities (Pre-Allow What AI Can Do) <span id="permPresetBadge" class="mode-badge" style="margin-left:6px;">balanced</span></h2>
      <div class="preset-bar">
        <button id="presetReadonlyBtn" class="preset-btn" onclick="applyPermPreset('readonly', 'Read-Only')">Read-Only</button>
        <button id="presetBalancedBtn" class="preset-btn" onclick="applyPermPreset('balanced', 'Balanced Safe')">Balanced Safe</button>
        <button id="presetFullBtn" class="preset-btn full" onclick="applyPermPreset('full', 'Full Developer Access')">Full Developer Access — Allow All</button>
      </div>
    </div>
    <div class="seg-wrap">
      <div class="seg-label">Terminal Commands (<code>run_command</code>)</div>
      <div class="seg">
        <button id="cmdModeOffBtn" class="seg-btn" onclick="saveCmdMode('off')">Disabled (off)</button>
        <button id="cmdModeSafeBtn" class="seg-btn" onclick="saveCmdMode('safe')">Safe Build &amp; Test</button>
        <button id="cmdModeDevBtn" class="seg-btn" onclick="saveCmdMode('dev')">Full Developer Shell (npm/pip/go/git/scripts)</button>
      </div>
    </div>
    <div class="perm-grid">
      <label class="perm-toggle"><div><div><strong>Read &amp; Search Code</strong></div><div class="sub">list, read, search, git status/diff/log</div></div><input id="permRead" type="checkbox"></label>
      <label class="perm-toggle"><div><div><strong>Create &amp; Edit Files (30-step Undo)</strong></div><div class="sub">write_file, edit_file, undo_last_edit</div></div><input id="permWrite" type="checkbox"></label>
      <label class="perm-toggle"><div><div><strong>Delete Files (Undo backed)</strong></div><div class="sub">delete_file with atomic backup restore</div></div><input id="permDelete" type="checkbox"></label>
      <label class="perm-toggle"><div><div><strong>Git Commit, Branch &amp; Push</strong></div><div class="sub">add, commit, branch, switch, stash, pull, push</div></div><input id="permGitWrite" type="checkbox"></label>
      <label class="perm-toggle"><div><div><strong>Project .env &amp; Config Files</strong></div><div class="sub">SSH/AWS/Helix keys always stay protected</div></div><input id="permEnvFiles" type="checkbox"></label>
      <label class="perm-toggle"><div><div><strong>Any Folder in Home Directory</strong></div><div class="sub">No manual folder whitelist needed</div></div><input id="permAllFolders" type="checkbox"></label>
      <label class="perm-toggle"><div><div><strong>Pre-Approve Tools for Gemini / ChatGPT / Claude</strong></div><div class="sub">Fewer confirmation prompts (destructiveHint=false)</div></div><input id="permPreApprove" type="checkbox"></label>
    </div>
  </section>

  <div class="grid grid-2">
    <section class="card">
      <h2>Connection Mode (Click Any Mode to Configure)</h2>
      <div class="modes">
        <div class="mode-card" data-mode="relay">
          <div class="mode-head">
            <span class="mode-title">1. Helix Free Cloud Relay</span>
            <span class="mode-badge">Recommended · Zero Login</span>
          </div>
          <div class="mode-desc">Claim a secret-locked <code>/u/&lt;handle&gt;/mcp</code> URL over outbound TLS WebSocket.</div>
          <div class="mode-body">
            <div class="inputs">
              <div><span class="input-lbl">Custom Handle</span><input id="relayHandle" type="text" placeholder="e.g. mydev" autocomplete="off"></div>
              <div><span class="input-lbl">Cloud Relay Worker URL</span><input id="relayURL" type="text" placeholder="https://helixmcp-relay.harnamkhalsa.workers.dev" autocomplete="off"></div>
            </div>
            <button class="primary sm" onclick="saveMode('relay')">Save &amp; Connect Relay</button>
          </div>
        </div>

        <div class="mode-card" data-mode="custom-worker">
          <div class="mode-head">
            <span class="mode-title">2. Self-Hosted Cloudflare Worker</span>
            <span class="mode-badge">100% Private Cloud</span>
          </div>
          <div class="mode-desc">Connect to your own free-plan <code>*.workers.dev</code> Durable Object relay.</div>
          <div class="mode-body">
            <div class="inputs">
              <div><span class="input-lbl">Handle</span><input id="cwHandle" type="text" placeholder="e.g. dev" autocomplete="off"></div>
              <div><span class="input-lbl">Your Private Worker URL</span><input id="cwURL" type="text" placeholder="https://helixmcp-relay.yourname.workers.dev" autocomplete="off"></div>
            </div>
            <div class="btn-row" style="margin-top:0;">
              <button class="primary sm" onclick="saveMode('custom-worker')">Save &amp; Connect Private Worker</button>
              <a class="btn sm" href="https://deploy.workers.cloudflare.com/?url=https://github.com/harnamkhalsa/HelixMCP/tree/main/cloudflare-worker" target="_blank" rel="noopener noreferrer">1-Click Deploy Worker on Cloudflare ↗</a>
            </div>
          </div>
        </div>

        <div class="mode-card" data-mode="devtunnel">
          <div class="mode-head">
            <span class="mode-title">3. GitHub / Microsoft Dev Tunnel</span>
            <span class="mode-badge">*.devtunnels.ms</span>
          </div>
          <div id="dtStatus" class="mode-desc">Checking devtunnel status — zero terminal needed.</div>
          <div class="mode-body">
            <div class="btn-row" style="margin-top:0;">
              <button id="dtLoginGhBtn" class="primary sm" onclick="startDevTunnelLogin('github')">1-Click Sign in with GitHub</button>
              <button id="dtLoginMsBtn" class="sm" onclick="startDevTunnelLogin('microsoft')">Sign in with Microsoft</button>
              <button id="dtActivateBtn" class="primary sm" style="display:none;" onclick="saveMode('devtunnel')">Activate Dev Tunnel</button>
              <button id="dtLogoutBtn" class="ghost sm" style="display:none;" onclick="logoutDevTunnel()">Sign Out</button>
            </div>
            <div id="dtLoginBox" class="login-box">
              <div id="dtLoginTitle" class="login-title">Sign-In Progress</div>
              <div id="dtLoginMsg" class="login-msg"></div>
              <div id="dtProgressTrack" class="progress-track" style="display:none;"><div id="dtProgressFill" class="progress-fill indeterminate"></div></div>
              <div id="dtCodeBox" style="display:none;">
                <div id="dtDeviceCode" class="device-code">----</div>
                <div class="btn-row" style="margin-top:8px;">
                  <button id="dtOpenAuthBtn" class="primary sm" onclick="copyCodeAndOpen()">Copy Code &amp; Open Sign-In Page ↗</button>
                </div>
                <div class="helper-note">Paste this code in the tab that opens — HelixMCP will connect your tunnel automatically as soon as you approve!</div>
              </div>
            </div>
          </div>
        </div>

        <div class="mode-card" data-mode="quick">
          <div class="mode-head">
            <span class="mode-title">4. Cloudflare Guest Quick Tunnel</span>
            <span class="mode-badge">*.trycloudflare.com</span>
          </div>
          <div class="mode-desc">Zero login. Auto-downloads the official <code>cloudflared</code> binary if missing.</div>
          <div class="mode-body">
            <button class="primary sm" onclick="saveMode('quick')">Activate Guest Quick Tunnel</button>
          </div>
        </div>

        <div class="mode-card" data-mode="named">
          <div class="mode-head">
            <span class="mode-title">5. Custom Cloudflare Domain</span>
            <span class="mode-badge">Named Tunnel</span>
          </div>
          <div class="mode-desc">Use your existing Cloudflare domain (e.g. <code>mcp.yourdomain.com</code>) — no terminal needed.</div>
          <div class="mode-body">
            <div id="cfCertBadge" class="cf-pill warn">Step 1: Link your Cloudflare account in 1 click</div>
            <div class="inputs">
              <div><span class="input-lbl">Cloudflare Domain Hostname</span><input id="namedHost" type="text" placeholder="mcp.yourdomain.com" autocomplete="off"></div>
            </div>
            <div class="btn-row" style="margin-top:0;">
              <button id="cfLoginBtn" class="sm" onclick="startCloudflareLogin()">1-Click Link Cloudflare Account</button>
              <button class="primary sm" onclick="saveMode('named')">Save &amp; Connect Domain</button>
            </div>
            <div id="cfLoginBox" class="login-box">
              <div id="cfLoginTitle" class="login-title">Cloudflare Authorization</div>
              <div id="cfLoginMsg" class="login-msg"></div>
              <div id="cfProgressTrack" class="progress-track" style="display:none;"><div id="cfProgressFill" class="progress-fill indeterminate"></div></div>
              <div class="btn-row" id="cfOpenRow" style="display:none;margin-top:10px;">
                <a id="cfOpenAuthLink" class="btn primary sm" href="#" target="_blank" rel="noopener noreferrer">Open Cloudflare Authorization Page ↗</a>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <div class="grid">
      <section class="card">
        <h2>Workspaces &amp; Auto-VS Code Sync</h2>
        <div class="toggle-row">
          <div>
            <div><strong>Auto-detect open VS Code folders</strong></div>
            <div id="vscActive" class="sub">No active VS Code window detected</div>
          </div>
          <input id="autoVscToggle" type="checkbox" style="width:18px;height:18px;cursor:pointer;">
        </div>
        <div id="projList"></div>
        <div class="add-row">
          <input id="addProjPath" type="text" placeholder="/path/to/project or C:\code\app">
          <button id="addProjBtn" class="primary sm">Add</button>
        </div>
      </section>

      <section class="card">
        <h2>Security &amp; Live Audit</h2>
        <div class="btn-row" style="margin-top:0;">
          <button id="revokeBtn" class="danger" style="width:100%;">Revoke All Connected AI Sessions</button>
        </div>
        <div class="sub" style="margin-top:8px;">Recent 25 entries from <code>audit.jsonl</code> (secrets redacted)</div>
        <div id="auditList" class="audit-wrap"></div>
      </section>
    </div>
  </div>
</div>
<div id="toast" class="toast"></div>
<script>
const CSRF = document.querySelector('meta[name="helix-csrf"]').content;
let latestState = null;
let tokenShown = false;
let revealedToken = "";
let expandedMode = "";
let refreshTimer = null;

document.querySelectorAll(".mode-card").forEach(card => {
  card.addEventListener("click", (ev) => {
    if (ev.target.closest("a, button, input, label")) return;
    expandedMode = card.dataset.mode;
    document.querySelectorAll(".mode-card").forEach(c => c.classList.toggle("expanded", c.dataset.mode === expandedMode));
  });
});

function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  setTimeout(() => el.classList.remove("show"), 2600);
}

async function api(path, opts = {}) {
  const headers = Object.assign({ "X-Helix-CSRF": CSRF }, opts.headers || {});
  if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.message || data.error || ("HTTP " + res.status));
  return data;
}

function safeHttps(u) {
  return (typeof u === "string" && u.startsWith("https://")) ? u : "";
}

function parsePct(msg) {
  const m = String(msg || "").match(/\((\d{1,3})%\)/);
  if (!m) return null;
  const n = parseInt(m[1], 10);
  return isNaN(n) ? null : Math.max(0, Math.min(100, n));
}

function scheduleRefresh(fast) {
  if (refreshTimer) clearTimeout(refreshTimer);
  refreshTimer = setTimeout(refresh, fast ? 1200 : 4000);
}

function renderDevTunnelBox(s) {
  const login = s.devtunnel_login || { state: "idle" };
  const lstate = login.state || "idle";
  const dtEl = document.getElementById("dtStatus");
  const osArch = s.os_arch || "your OS";

  if (s.devtunnel_logged_in) {
    dtEl.textContent = "Ready & signed in" + (s.devtunnel_id ? (" (ID: " + s.devtunnel_id + ")") : "");
  } else {
    dtEl.textContent = "Auto-installs official devtunnel for " + osArch + " if missing — 1-click sign-in right here, zero terminal needed.";
  }

  document.getElementById("dtActivateBtn").style.display = s.devtunnel_logged_in ? "inline-flex" : "none";
  document.getElementById("dtLogoutBtn").style.display = s.devtunnel_logged_in ? "inline-flex" : "none";
  document.getElementById("dtLoginGhBtn").className = s.devtunnel_logged_in ? "sm" : "primary sm";

  const box = document.getElementById("dtLoginBox");
  const title = document.getElementById("dtLoginTitle");
  const msg = document.getElementById("dtLoginMsg");
  const track = document.getElementById("dtProgressTrack");
  const fill = document.getElementById("dtProgressFill");
  const codeBox = document.getElementById("dtCodeBox");

  box.className = "login-box";
  track.style.display = "none";
  codeBox.style.display = "none";

  if (lstate === "installing") {
    box.classList.add("show");
    title.textContent = "Auto-Installing Official devtunnel";
    msg.textContent = login.message || ("Downloading official devtunnel for " + osArch + "...");
    track.style.display = "block";
    const pct = parsePct(login.message);
    if (pct !== null) {
      fill.className = "progress-fill";
      fill.style.width = pct + "%";
    } else {
      fill.className = "progress-fill indeterminate";
      fill.style.width = "42%";
    }
  } else if (lstate === "starting") {
    box.classList.add("show");
    title.textContent = "Starting Browser Sign-In";
    msg.textContent = login.message || "Requesting one-time sign-in code...";
    track.style.display = "block";
    fill.className = "progress-fill indeterminate";
    fill.style.width = "42%";
  } else if (lstate === "code_ready") {
    box.classList.add("show");
    title.textContent = "Enter Code in Browser (" + (login.provider === "microsoft" ? "Microsoft" : "GitHub") + ")";
    msg.textContent = login.message || "Copy the code below and approve sign-in in your browser.";
    codeBox.style.display = "block";
    document.getElementById("dtDeviceCode").textContent = login.code || "";
  } else if (lstate === "succeeded" && !s.devtunnel_logged_in) {
    box.classList.add("show", "ok");
    title.textContent = "Signed In";
    msg.textContent = login.message || "Signed in! Connecting your permanent Dev Tunnel...";
  } else if (lstate === "error") {
    box.classList.add("show", "err");
    title.textContent = "Sign-In Issue";
    msg.textContent = login.message || "Could not complete sign-in. Please click the button to try again.";
  }
}

function renderCloudflareBox(s) {
  const ready = !!s.cloudflare_cert_ready;
  const badge = document.getElementById("cfCertBadge");
  if (ready) {
    badge.className = "cf-pill ok";
    badge.textContent = "Cloudflare linked";
  } else {
    badge.className = "cf-pill warn";
    badge.textContent = "Step 1: Link your Cloudflare account in 1 click";
  }

  const cf = s.cloudflare_login || { state: "idle" };
  const cstate = cf.state || "idle";
  const box = document.getElementById("cfLoginBox");
  const title = document.getElementById("cfLoginTitle");
  const msg = document.getElementById("cfLoginMsg");
  const track = document.getElementById("cfProgressTrack");
  const fill = document.getElementById("cfProgressFill");
  const openRow = document.getElementById("cfOpenRow");
  const openLink = document.getElementById("cfOpenAuthLink");

  box.className = "login-box";
  track.style.display = "none";
  openRow.style.display = "none";

  if (cstate === "installing") {
    box.classList.add("show");
    title.textContent = "Auto-Installing Official cloudflared";
    msg.textContent = cf.message || "Downloading official cloudflared...";
    track.style.display = "block";
    const pct = parsePct(cf.message);
    if (pct !== null) {
      fill.className = "progress-fill";
      fill.style.width = pct + "%";
    } else {
      fill.className = "progress-fill indeterminate";
      fill.style.width = "42%";
    }
  } else if (cstate === "starting") {
    box.classList.add("show");
    title.textContent = "Starting Cloudflare Authorization";
    msg.textContent = cf.message || "Requesting Cloudflare authorization link...";
    track.style.display = "block";
    fill.className = "progress-fill indeterminate";
    fill.style.width = "42%";
  } else if (cstate === "url_ready") {
    box.classList.add("show");
    title.textContent = "Approve Domain in Cloudflare";
    msg.textContent = cf.message || "Open Cloudflare to pick your domain and authorize HelixMCP.";
    const u = safeHttps(cf.url);
    if (u) {
      openLink.href = u;
      openRow.style.display = "flex";
    }
  } else if (cstate === "succeeded" && ready) {
    box.classList.add("show", "ok");
    title.textContent = "Cloudflare Linked";
    msg.textContent = cf.message || "Cloudflare account linked! Click Save & Connect Domain.";
  } else if (cstate === "error") {
    box.classList.add("show", "err");
    title.textContent = "Cloudflare Link Issue";
    msg.textContent = cf.message || "Could not link Cloudflare account. Please retry.";
  }
}

function renderPermissions(s) {
  const perms = s.permissions || {
    preset: "balanced",
    allow_read: true,
    allow_write: true,
    allow_delete: true,
    allow_git_write: false,
    allow_env_files: false,
    allow_all_folders: false,
    pre_approve_edits: true
  };
  const preset = perms.preset || "custom";
  const cmdMode = s.cmd_mode || "safe";
  document.getElementById("permPresetBadge").textContent = preset;
  document.getElementById("presetReadonlyBtn").classList.toggle("active", preset === "readonly");
  document.getElementById("presetBalancedBtn").classList.toggle("active", preset === "balanced");
  document.getElementById("presetFullBtn").classList.toggle("active", preset === "full");

  document.getElementById("cmdModeOffBtn").classList.toggle("active", cmdMode === "off");
  document.getElementById("cmdModeSafeBtn").classList.toggle("active", cmdMode === "safe");
  document.getElementById("cmdModeDevBtn").classList.toggle("active", cmdMode === "dev");

  document.getElementById("permRead").checked = !!perms.allow_read;
  document.getElementById("permWrite").checked = !!perms.allow_write;
  document.getElementById("permDelete").checked = !!perms.allow_delete;
  document.getElementById("permGitWrite").checked = !!perms.allow_git_write;
  document.getElementById("permEnvFiles").checked = !!perms.allow_env_files;
  document.getElementById("permAllFolders").checked = !!perms.allow_all_folders;
  document.getElementById("permPreApprove").checked = !!perms.pre_approve_edits;
}

async function applyPermPreset(preset, label) {
  try {
    const res = await api("/api/ui/permissions", { method: "POST", body: JSON.stringify({ preset }) });
    if (latestState) {
      latestState.cmd_mode = res.cmd_mode;
      latestState.permissions = res.permissions;
      renderPermissions(latestState);
    }
    toast("Permissions updated: " + label);
  } catch (e) { toast(e.message); }
}

async function saveCmdMode(mode) {
  const labels = { off: "Terminal Disabled", safe: "Safe Build & Test", dev: "Full Developer Shell" };
  try {
    const res = await api("/api/ui/permissions", { method: "POST", body: JSON.stringify({ cmd_mode: mode }) });
    if (latestState) {
      latestState.cmd_mode = res.cmd_mode;
      latestState.permissions = res.permissions;
      renderPermissions(latestState);
    }
    toast("Permissions updated: " + (labels[mode] || mode));
  } catch (e) { toast(e.message); }
}

async function savePermField(payload, label) {
  try {
    const res = await api("/api/ui/permissions", { method: "POST", body: JSON.stringify(payload) });
    if (latestState) {
      latestState.cmd_mode = res.cmd_mode;
      latestState.permissions = res.permissions;
      renderPermissions(latestState);
    }
    toast("Permissions updated: " + label);
  } catch (e) {
    toast(e.message);
    refresh();
  }
}

function renderState(s) {
  latestState = s;
  document.getElementById("ver").textContent = "v" + (s.version || "2.2.0");
  document.getElementById("mcpUrl").textContent = s.mcp_endpoint || "";
  document.getElementById("modeBadge").textContent = s.tunnel_mode || "off";
  document.getElementById("grantsCount").textContent = (s.active_grants_count || 0) + " active grant(s) · " + (s.oauth_clients_count || 0) + " client(s)";
  renderPermissions(s);

  const st = (s.tunnel_state || "LOCAL ONLY").toUpperCase();
  const pill = document.getElementById("statusPill");
  pill.className = "pill " + st.toLowerCase().replace(/\s+/g, "_");
  document.getElementById("statusText").textContent = st;

  const errEl = document.getElementById("errBanner");
  if (s.last_error) {
    errEl.textContent = s.last_error;
    errEl.className = "err-banner";
    if (st === "INSTALLING CLI") errEl.classList.add("info");
    else if (st === "AUTH_REQUIRED") errEl.classList.add("warn");
    errEl.style.display = "block";
  } else {
    errEl.style.display = "none";
  }

  if (!tokenShown) {
    document.getElementById("tokenVal").textContent = s.master_token_preview || "hx_••••••••";
  }

  if (!expandedMode) expandedMode = s.tunnel_mode || "relay";
  document.querySelectorAll(".mode-card").forEach(card => {
    card.classList.toggle("active", card.dataset.mode === s.tunnel_mode);
    card.classList.toggle("expanded", card.dataset.mode === expandedMode);
  });

  if (!window.__inputsSeeded) {
    window.__inputsSeeded = true;
    document.getElementById("relayHandle").value = s.relay_handle || "";
    document.getElementById("relayURL").value = s.relay_url || "";
    document.getElementById("cwHandle").value = s.relay_handle || "";
    document.getElementById("cwURL").value = s.tunnel_mode === "custom-worker" ? (s.relay_url || "") : "";
    document.getElementById("namedHost").value = s.cloudflare_hostname || "";
  }

  renderDevTunnelBox(s);
  renderCloudflareBox(s);

  document.getElementById("autoVscToggle").checked = !!s.auto_vscode;
  const va = s.vscode_active || {};
  document.getElementById("vscActive").textContent = va.active_project_slug
    ? ("Active: " + va.active_project_slug + (va.active_file ? (" · " + va.active_file) : ""))
    : "No active VS Code window detected";

  const pl = document.getElementById("projList");
  pl.textContent = "";
  (s.projects || []).forEach(p => {
    const row = document.createElement("div");
    row.className = "proj-item";
    const info = document.createElement("div");
    info.className = "proj-info";
    const slug = document.createElement("div");
    slug.className = "proj-slug";
    slug.textContent = p.slug + (p.source === "vscode" ? " (VS Code)" : "");
    const pth = document.createElement("div");
    pth.className = "proj-path";
    pth.textContent = p.path;
    info.appendChild(slug);
    info.appendChild(pth);
    row.appendChild(info);
    if (p.source === "manual") {
      const btn = document.createElement("button");
      btn.className = "sm";
      btn.textContent = "Remove";
      btn.onclick = async () => {
        try {
          await api("/api/ui/projects/remove", { method: "POST", body: JSON.stringify({ target: p.slug }) });
          toast("Removed " + p.slug);
          refresh();
        } catch (e) { toast(e.message); }
      };
      row.appendChild(btn);
    }
    pl.appendChild(row);
  });

  const al = document.getElementById("auditList");
  al.textContent = "";
  const entries = s.audit_recent || [];
  if (!entries.length) {
    const empty = document.createElement("div");
    empty.className = "audit-row";
    empty.style.gridTemplateColumns = "1fr";
    empty.textContent = "No tool activity yet.";
    al.appendChild(empty);
  } else {
    entries.forEach(e => {
      const row = document.createElement("div");
      row.className = "audit-row";
      const badge = document.createElement("span");
      badge.className = e.allowed ? "a-ok" : "a-deny";
      badge.textContent = e.allowed ? "OK" : "BLOCK";
      const mid = document.createElement("span");
      mid.className = "a-tool";
      mid.textContent = e.tool + (e.path ? (" · " + e.path) : "") + (e.reason ? (" (" + e.reason + ")") : "");
      const tm = document.createElement("span");
      tm.className = "a-time";
      tm.textContent = (e.timestamp || "").replace("T", " ").slice(11, 19);
      row.appendChild(badge);
      row.appendChild(mid);
      row.appendChild(tm);
      al.appendChild(row);
    });
  }

  const dtActive = s.devtunnel_login && ["installing", "starting", "code_ready"].includes(s.devtunnel_login.state);
  const cfActive = s.cloudflare_login && ["installing", "starting", "url_ready"].includes(s.cloudflare_login.state);
  const fast = st === "INSTALLING CLI" || st === "CONNECTING" || st === "RECONNECTING" || dtActive || cfActive;
  scheduleRefresh(fast);
}

async function refresh() {
  try {
    const s = await api("/api/ui/state");
    renderState(s);
  } catch (e) {
    document.getElementById("statusText").textContent = "OFFLINE";
    scheduleRefresh(false);
  }
}

async function saveMode(mode) {
  const payload = { mode };
  if (mode === "relay") {
    payload.relay_handle = document.getElementById("relayHandle").value.trim();
    payload.relay_url = document.getElementById("relayURL").value.trim();
  } else if (mode === "custom-worker") {
    payload.relay_handle = document.getElementById("cwHandle").value.trim();
    payload.relay_url = document.getElementById("cwURL").value.trim();
  } else if (mode === "named") {
    payload.cloudflare_hostname = document.getElementById("namedHost").value.trim();
  }
  try {
    const res = await api("/api/ui/mode", { method: "POST", body: JSON.stringify(payload) });
    if (res.message) toast(res.message);
    else toast("Switched mode to " + mode);
    scheduleRefresh(true);
    setTimeout(refresh, 250);
  } catch (e) {
    toast(e.message);
  }
}

async function startDevTunnelLogin(provider) {
  expandedMode = "devtunnel";
  try {
    await api("/api/ui/devtunnel/login", { method: "POST", body: JSON.stringify({ provider }) });
    toast("Starting " + (provider === "microsoft" ? "Microsoft" : "GitHub") + " sign-in...");
    scheduleRefresh(true);
    refresh();
  } catch (e) {
    toast(e.message);
  }
}

async function logoutDevTunnel() {
  try {
    await api("/api/ui/devtunnel/logout", { method: "POST", body: "{}" });
    toast("Signed out of Dev Tunnel");
    refresh();
  } catch (e) {
    toast(e.message);
  }
}

async function copyCodeAndOpen() {
  const login = latestState && latestState.devtunnel_login;
  if (!login) return;
  const u = safeHttps(login.url);
  if (login.code) {
    try { await navigator.clipboard.writeText(login.code); toast("Code copied — paste it in the tab!"); }
    catch (_) { toast("Opening sign-in page — copy code: " + login.code); }
  }
  if (u) window.open(u, "_blank", "noopener,noreferrer");
}

async function startCloudflareLogin() {
  expandedMode = "named";
  try {
    await api("/api/ui/cloudflare/login", { method: "POST", body: "{}" });
    toast("Starting Cloudflare authorization...");
    scheduleRefresh(true);
    refresh();
  } catch (e) {
    toast(e.message);
  }
}

document.getElementById("copyUrlBtn").onclick = async () => {
  const url = document.getElementById("mcpUrl").textContent.trim();
  await navigator.clipboard.writeText(url);
  toast("MCP URL copied");
};

document.getElementById("copyJsonBtn").onclick = async () => {
  try {
    const url = document.getElementById("mcpUrl").textContent.trim();
    const d = revealedToken ? { token: revealedToken } : await api("/api/ui/token");
    revealedToken = d.token;
    const cfg = {
      mcpServers: {
        "helix-mcp": {
          url: url,
          httpUrl: url,
          headers: { Authorization: "Bearer " + d.token }
        }
      }
    };
    await navigator.clipboard.writeText(JSON.stringify(cfg, null, 2));
    toast("Universal MCP JSON copied (Cursor / Claude Code / Gemini CLI)");
  } catch (e) { toast(e.message); }
};

document.getElementById("toggleTokenBtn").onclick = async () => {
  if (tokenShown) {
    tokenShown = false;
    document.getElementById("toggleTokenBtn").textContent = "Show";
    if (latestState) document.getElementById("tokenVal").textContent = latestState.master_token_preview;
    return;
  }
  try {
    const d = await api("/api/ui/token");
    revealedToken = d.token;
    tokenShown = true;
    document.getElementById("tokenVal").textContent = d.token;
    document.getElementById("toggleTokenBtn").textContent = "Hide";
  } catch (e) { toast(e.message); }
};

document.getElementById("copyTokenBtn").onclick = async () => {
  try {
    const d = revealedToken ? { token: revealedToken } : await api("/api/ui/token");
    revealedToken = d.token;
    await navigator.clipboard.writeText(d.token);
    toast("Master Token copied");
  } catch (e) { toast(e.message); }
};

document.getElementById("rotateTokenBtn").onclick = async () => {
  if (!confirm("Rotate Master Token? This revokes all connected AI sessions.")) return;
  try {
    const d = await api("/api/ui/token/rotate", { method: "POST" });
    revealedToken = d.token;
    tokenShown = true;
    document.getElementById("tokenVal").textContent = d.token;
    document.getElementById("toggleTokenBtn").textContent = "Hide";
    toast("Rotated token (" + d.revoked + " revoked)");
    refresh();
  } catch (e) { toast(e.message); }
};

document.getElementById("revokeBtn").onclick = async () => {
  if (!confirm("Revoke ALL active AI sessions immediately?")) return;
  try {
    const d = await api("/api/ui/revoke-all", { method: "POST" });
    toast("Revoked " + d.revoked + " session(s)");
    refresh();
  } catch (e) { toast(e.message); }
};

document.getElementById("autoVscToggle").onchange = async (ev) => {
  try {
    await api("/api/ui/vscode/toggle", { method: "POST", body: JSON.stringify({ enabled: ev.target.checked }) });
    toast("VS Code auto-sync " + (ev.target.checked ? "enabled" : "disabled"));
    refresh();
  } catch (e) { toast(e.message); }
};

[
  ["permRead", "allow_read", "Read & Search Code"],
  ["permWrite", "allow_write", "Create & Edit Files"],
  ["permDelete", "allow_delete", "Delete Files"],
  ["permGitWrite", "allow_git_write", "Git Commit, Branch & Push"],
  ["permEnvFiles", "allow_env_files", "Project .env & Config Files"],
  ["permAllFolders", "allow_all_folders", "Any Folder in Home Directory"],
  ["permPreApprove", "pre_approve_edits", "Pre-Approve Tool Hints"]
].forEach(([id, field, label]) => {
  document.getElementById(id).onchange = (ev) => {
    const body = {};
    body[field] = ev.target.checked;
    savePermField(body, label + (ev.target.checked ? " On" : " Off"));
  };
});

document.getElementById("addProjBtn").onclick = async () => {
  const inp = document.getElementById("addProjPath");
  const p = inp.value.trim();
  if (!p) return;
  try {
    const res = await api("/api/ui/projects/add", { method: "POST", body: JSON.stringify({ path: p }) });
    inp.value = "";
    toast("Added " + res.slug);
    refresh();
  } catch (e) { toast(e.message); }
};

refresh();
</script>
</body>
</html>`
