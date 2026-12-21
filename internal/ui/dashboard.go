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
)

// Dashboard serves the loopback-only Local Web Dashboard UI and /api/ui/* JSON API.
type Dashboard struct {
	store     *config.Store
	sup       *tunnel.Supervisor
	port      int
	csrfToken string
	handler   http.Handler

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
	return &Dashboard{
		store:     store,
		sup:       sup,
		port:      port,
		csrfToken: hex.EncodeToString(b),
	}, nil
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

func (d *Dashboard) cachedDevTunnelStatus(ctx context.Context) (bool, bool, string) {
	d.dtMu.Lock()
	if !d.dtCheckedAt.IsZero() && time.Since(d.dtCheckedAt) < 10*time.Second {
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

	dtInstalled, dtLoggedIn, dtDetail := d.cachedDevTunnelStatus(r.Context())

	writeJSON(w, http.StatusOK, map[string]any{
		"version":              config.Version,
		"port":                 d.port,
		"tunnel_mode":          snap.Mode,
		"tunnel_state":         snap.State,
		"public_url":           snap.PublicURL,
		"mcp_endpoint":         mcpEP,
		"last_error":           snap.LastError,
		"relay_url":            relayURL,
		"relay_handle":         rawCfg.RelayHandle,
		"cloudflare_hostname":  rawCfg.CloudflareHostname,
		"tunnel_name":          rawCfg.TunnelName,
		"devtunnel_id":         rawCfg.DevTunnelID,
		"devtunnel_installed":  dtInstalled,
		"devtunnel_logged_in":  dtLoggedIn,
		"devtunnel_status":     dtDetail,
		"master_token_preview": maskToken(tok),
		"auto_vscode":          autoVSCode,
		"vscode_active":        vsc,
		"projects":             projects,
		"oauth_clients_count":  len(oauthSt.Clients),
		"active_grants_count":  activeGrants,
		"audit_recent":         readRecentAudit(d.store.AuditPath(), 25),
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

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"tunnel_mode":         cfg.TunnelMode,
		"relay_url":           cfg.RelayURL,
		"relay_handle":        cfg.RelayHandle,
		"cloudflare_hostname": cfg.CloudflareHostname,
	})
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
<title>HelixMCP v2.0 — Local Dashboard</title>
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
  .pill.error, .pill.handle_taken, .pill.auth_required { border-color: rgba(239,68,68,.5); background: rgba(239,68,68,.12); color: #fca5a5; }
  .pill.error .dot, .pill.handle_taken .dot, .pill.auth_required .dot { background: var(--err); }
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
  button.sm { padding: 7px 12px; font-size: 12px; }
  .err-banner { margin-top: 14px; background: rgba(239,68,68,.12); border: 1px solid rgba(239,68,68,.45); color: #fecaca; border-radius: 10px; padding: 10px 14px; font-size: 12.5px; display: none; word-break: break-word; }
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
        <h1>HelixMCP <span id="ver" class="sub">v2.0.0</span></h1>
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

  <div class="grid grid-2">
    <section class="card">
      <h2>Connection Mode (Click Any Mode to Configure)</h2>
      <div class="modes">
        <div class="mode-card" data-mode="relay">
          <div class="mode-head">
            <span class="mode-title">1. Helix Free Cloud Relay</span>
            <span class="mode-badge">Zero Login · Permanent</span>
          </div>
          <div class="mode-desc">Claim a secret-locked <code>/u/&lt;handle&gt;/mcp</code> URL over outbound TLS WebSocket.</div>
          <div class="mode-body">
            <div class="inputs">
              <div><span class="input-lbl">Custom Handle</span><input id="relayHandle" type="text" placeholder="e.g. jasveer" autocomplete="off"></div>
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
            <button class="primary sm" onclick="saveMode('custom-worker')">Save &amp; Connect Private Worker</button>
          </div>
        </div>

        <div class="mode-card" data-mode="devtunnel">
          <div class="mode-head">
            <span class="mode-title">3. GitHub / Microsoft Dev Tunnel</span>
            <span class="mode-badge">*.devtunnels.ms</span>
          </div>
          <div id="dtStatus" class="mode-desc">Checking devtunnel CLI status...</div>
          <div class="mode-body">
            <button class="primary sm" onclick="saveMode('devtunnel')">Activate GitHub Dev Tunnel</button>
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
          <div class="mode-desc">Use your existing Cloudflare domain (e.g. <code>mcp.yourdomain.com</code>).</div>
          <div class="mode-body">
            <div class="inputs">
              <div><span class="input-lbl">Cloudflare Domain Hostname</span><input id="namedHost" type="text" placeholder="mcp.yourdomain.com" autocomplete="off"></div>
            </div>
            <button class="primary sm" onclick="saveMode('named')">Save &amp; Connect Domain</button>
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
document.querySelectorAll(".mode-card").forEach(card => {
  card.addEventListener("click", (ev) => {
    if (ev.target.tagName === "INPUT" || ev.target.tagName === "BUTTON") return;
    expandedMode = card.dataset.mode;
    document.querySelectorAll(".mode-card").forEach(c => c.classList.toggle("expanded", c.dataset.mode === expandedMode));
  });
});

function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  setTimeout(() => el.classList.remove("show"), 2200);
}

async function api(path, opts = {}) {
  const headers = Object.assign({ "X-Helix-CSRF": CSRF }, opts.headers || {});
  if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.message || data.error || ("HTTP " + res.status));
  return data;
}

function renderState(s) {
  latestState = s;
  document.getElementById("ver").textContent = "v" + (s.version || "2.0.0");
  document.getElementById("mcpUrl").textContent = s.mcp_endpoint || "";
  document.getElementById("modeBadge").textContent = s.tunnel_mode || "off";
  document.getElementById("grantsCount").textContent = (s.active_grants_count || 0) + " active grant(s) · " + (s.oauth_clients_count || 0) + " client(s)";

  const st = (s.tunnel_state || "LOCAL ONLY").toUpperCase();
  const pill = document.getElementById("statusPill");
  pill.className = "pill " + st.toLowerCase().replace(/\s+/g, "_");
  document.getElementById("statusText").textContent = st;

  const errEl = document.getElementById("errBanner");
  if (s.last_error) {
    errEl.textContent = s.last_error;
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

  const dtEl = document.getElementById("dtStatus");
  if (!s.devtunnel_installed) {
    dtEl.textContent = "devtunnel CLI not installed (https://aka.ms/devtunnels/cli).";
  } else if (!s.devtunnel_logged_in) {
    dtEl.textContent = "Installed — sign in once: devtunnel user login -g";
  } else {
    dtEl.textContent = "Ready & signed in" + (s.devtunnel_id ? (" (ID: " + s.devtunnel_id + ")") : "");
  }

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
}

async function refresh() {
  try {
    const s = await api("/api/ui/state");
    renderState(s);
  } catch (e) {
    document.getElementById("statusText").textContent = "OFFLINE";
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
    await api("/api/ui/mode", { method: "POST", body: JSON.stringify(payload) });
    toast("Switched mode to " + mode);
    setTimeout(refresh, 400);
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
setInterval(refresh, 4000);
</script>
</body>
</html>`
