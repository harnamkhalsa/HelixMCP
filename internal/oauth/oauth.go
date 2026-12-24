package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"helixmcp/internal/config"
	"helixmcp/internal/security"
)

const (
	authCodeTTL        = 5 * time.Minute
	maxPendingCodes    = 50
	maxRegisterBody    = 16 * 1024
	maxTokenBody       = 64 * 1024
	maxAuthorizeBody   = 16 * 1024
	defaultScope       = "mcp:tools"
	maxRedirectURIs    = 10
	maxClientNameBytes = 120
)

func generateCSPNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type authCode struct {
	Code          string
	ClientID      string
	ClientName    string
	RedirectURI   string
	CodeChallenge string
	Scope         string
	State         string
	ExpiresAt     time.Time
}

// Handler implements OAuth 2.1 + PKCE S256 + RFC 9728 / RFC 8414 metadata.
type Handler struct {
	store          *config.Store
	fallbackPort   int
	getPublicURL   func() string
	registerLimit  *security.RateLimiter
	globalRegLimit *security.RateLimiter
	authFailLimit  *security.RateLimiter

	mu    sync.Mutex
	codes map[string]authCode
}

// NewHandler creates an OAuth handler backed by store.
func NewHandler(store *config.Store, fallbackPort int, getPublicURL func() string) *Handler {
	return &Handler{
		store:          store,
		fallbackPort:   fallbackPort,
		getPublicURL:   getPublicURL,
		registerLimit:  security.NewRateLimiter(20, time.Hour),
		globalRegLimit: security.NewRateLimiter(60, time.Hour),
		authFailLimit:  security.NewRateLimiter(10, 5*time.Minute),
		codes:          make(map[string]authCode),
	}
}

// canonicalOrigin normalizes scheme + host (stripping default :80/:443 ports and any path).
func canonicalOrigin(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if port != "" && !((scheme == "http" && port == "80") || (scheme == "https" && port == "443")) {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

func (h *Handler) isValidAuthorizeOrigin(r *http.Request, orig, sfs string) bool {
	if orig == "" {
		return true
	}
	if orig == "null" {
		return sfs == "same-origin"
	}
	got := canonicalOrigin(orig)
	if got == "" {
		return false
	}
	if exp := canonicalOrigin(h.Origin(r)); exp != "" && got == exp {
		return true
	}
	if h.getPublicURL != nil {
		if pub := canonicalOrigin(h.getPublicURL()); pub != "" && got == pub {
			return true
		}
	}
	// Microsoft Dev Tunnels (`devtunnel host`) rewrites matching public *.devtunnels.ms
	// Origin headers to the local forwarded target (e.g. http://localhost:39400) while
	// preserving Sec-Fetch-Site and leaving cross-site attacker origins untouched.
	if sfs != "cross-site" {
		if rh := strings.TrimSpace(r.Host); rh != "" {
			if got == canonicalOrigin("http://"+rh) || got == canonicalOrigin("https://"+rh) {
				return true
			}
		}
		if h.fallbackPort > 0 {
			p := fmt.Sprintf("%d", h.fallbackPort)
			if got == "http://localhost:"+p || got == "http://127.0.0.1:"+p || got == "http://[::1]:"+p {
				return true
			}
		}
	}
	return false
}
func (h *Handler) Origin(r *http.Request) string {
	proto := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")))
	if proto != "http" && proto != "https" {
		if r.TLS != nil || strings.TrimSpace(r.Header.Get("Cf-Ray")) != "" {
			proto = "https"
		} else {
			proto = "http"
		}
	}

	host := ""
	if xfh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); xfh != "" {
		first := strings.TrimSpace(strings.Split(xfh, ",")[0])
		if config.ValidateHostHeader(first) {
			host = first
		}
	}
	if host == "" {
		rh := strings.TrimSpace(r.Host)
		if config.ValidateHostHeader(rh) {
			host = rh
		}
	}
	if host == "" && h.getPublicURL != nil {
		if pu := strings.TrimSpace(h.getPublicURL()); pu != "" {
			if u, err := url.Parse(pu); err == nil && u.Host != "" && config.ValidateHostHeader(u.Host) {
				return u.Scheme + "://" + u.Host
			}
		}
	}
	if host == "" {
		return fmt.Sprintf("http://127.0.0.1:%d", h.fallbackPort)
	}
	return proto + "://" + host
}

// RequestBasePath returns a validated /u/<handle> base path from X-Helix-Base-Path
// or from the request URL path (including /.well-known/.../u/<handle>).
// Invalid header values are ignored.
func RequestBasePath(r *http.Request) string {
	if raw := strings.TrimRight(strings.TrimSpace(r.Header.Get("X-Helix-Base-Path")), "/"); raw != "" {
		if config.ValidateBasePath(raw) {
			return raw
		}
	}
	p := r.URL.Path
	if bp, _ := config.ExtractBasePath(p); bp != "" {
		return bp
	}
	for _, prefix := range []string{
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-authorization-server",
		"/.well-known/openid-configuration",
	} {
		if strings.HasPrefix(p, prefix+"/") {
			suffix := strings.TrimPrefix(p, prefix)
			if bp, _ := config.ExtractBasePath(suffix); bp != "" {
				return bp
			}
		}
	}
	return ""
}

// CanHandle reports whether path belongs to OAuth metadata or endpoints.
func CanHandle(path string) bool {
	if _, rest := config.ExtractBasePath(path); rest != path {
		path = rest
	}
	if path == "/.well-known/oauth-protected-resource" ||
		strings.HasPrefix(path, "/.well-known/oauth-protected-resource/") ||
		path == "/.well-known/oauth-authorization-server" ||
		strings.HasPrefix(path, "/.well-known/oauth-authorization-server/") ||
		path == "/.well-known/openid-configuration" ||
		strings.HasPrefix(path, "/.well-known/openid-configuration/") {
		return true
	}
	switch path {
	case "/oauth/register", "/oauth/authorize", "/oauth/token":
		return true
	default:
		return false
	}
}

// ServeHTTP dispatches OAuth metadata and endpoints.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if bp, rest := config.ExtractBasePath(p); bp != "" {
		r = r.Clone(r.Context())
		r.URL.Path = rest
		if strings.TrimSpace(r.Header.Get("X-Helix-Base-Path")) == "" {
			r.Header.Set("X-Helix-Base-Path", bp)
		}
		p = rest
	}
	switch {
	case p == "/.well-known/oauth-protected-resource" || strings.HasPrefix(p, "/.well-known/oauth-protected-resource/"):
		h.handleProtectedResource(w, r)
	case p == "/.well-known/oauth-authorization-server" || strings.HasPrefix(p, "/.well-known/oauth-authorization-server/") ||
		p == "/.well-known/openid-configuration" || strings.HasPrefix(p, "/.well-known/openid-configuration/"):
		h.handleAuthServerMetadata(w, r)
	case p == "/oauth/register":
		h.handleRegister(w, r)
	case p == "/oauth/authorize":
		h.handleAuthorize(w, r)
	case p == "/oauth/token":
		h.handleToken(w, r)
	default:
		writeJSONError(w, http.StatusNotFound, "not_found", "Unknown OAuth endpoint")
	}
}

func (h *Handler) handleProtectedResource(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use GET")
		return
	}
	origin := h.Origin(r)
	basePath := RequestBasePath(r)
	const prefix = "/.well-known/oauth-protected-resource"
	var suffix string
	if strings.HasPrefix(r.URL.Path, prefix+"/") {
		s := strings.TrimPrefix(r.URL.Path, prefix)
		if s != "" && !strings.Contains(s, "..") && !strings.ContainsAny(s, "\r\n") {
			suffix = s
		}
	}

	var resource string
	var authServers []string
	if basePath != "" {
		switch {
		case suffix == "" || suffix == "/" || suffix == basePath:
			resource = origin + basePath + "/mcp"
		case strings.HasPrefix(suffix, basePath+"/"):
			resource = origin + suffix
		default:
			resource = origin + basePath + suffix
		}
		authServers = []string{origin + basePath}
	} else {
		if suffix == "" {
			suffix = "/mcp"
		}
		resource = origin + suffix
		authServers = []string{origin}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 resource,
		"authorization_servers":    authServers,
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{defaultScope},
	})
}

func (h *Handler) handleAuthServerMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use GET")
		return
	}
	issuer := h.Origin(r) + RequestBasePath(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "/oauth/authorize",
		"token_endpoint":                        issuer + "/oauth/token",
		"registration_endpoint":                 issuer + "/oauth/register",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post", "client_secret_basic"},
		"scopes_supported":                      []string{defaultScope},
	})
}

func validateRedirectURI(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.User != nil || u.Fragment != "" || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		return true
	case "http":
		hn := strings.ToLower(u.Hostname())
		return hn == "127.0.0.1" || hn == "localhost" || hn == "::1"
	default:
		return false
	}
}

func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use POST")
		return
	}
	ip := security.ClientIP(r)
	if !h.globalRegLimit.Allow("global") || !h.registerLimit.Allow(ip) {
		writeJSONError(w, http.StatusTooManyRequests, "rate_limited", "Too many client registrations; try again later")
		return
	}

	var req struct {
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxRegisterBody)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_client_metadata", "Malformed JSON body")
		return
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > maxRedirectURIs {
		writeJSONError(w, http.StatusBadRequest, "invalid_redirect_uri", "Provide between 1 and 10 redirect_uris")
		return
	}
	cleanURIs := make([]string, 0, len(req.RedirectURIs))
	for _, ru := range req.RedirectURIs {
		ru = strings.TrimSpace(ru)
		if !validateRedirectURI(ru) {
			writeJSONError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uri must use https:// or http://127.0.0.1 / http://localhost")
			return
		}
		cleanURIs = append(cleanURIs, ru)
	}

	authMethod := strings.TrimSpace(req.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = "client_secret_post"
	}
	switch authMethod {
	case "none", "client_secret_post", "client_secret_basic":
	default:
		writeJSONError(w, http.StatusBadRequest, "invalid_client_metadata", "Unsupported token_endpoint_auth_method")
		return
	}

	clientName := strings.TrimSpace(req.ClientName)
	if clientName == "" {
		clientName = "MCP Client"
	}
	if len(clientName) > maxClientNameBytes {
		clientName = clientName[:maxClientNameBytes]
	}

	clientID, err := config.GenerateToken("hxc_", 12)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "server_error", "Failed to generate client_id")
		return
	}

	var clientSecret string
	var secretHash string
	if authMethod != "none" {
		clientSecret, err = config.GenerateToken("hxs_", 24)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "server_error", "Failed to generate client_secret")
			return
		}
		secretHash = config.HashToken(clientSecret)
	}

	now := time.Now().UTC()
	rec := config.OAuthClient{
		ClientID:                clientID,
		ClientSecretHash:        secretHash,
		ClientName:              clientName,
		RedirectURIs:            cleanURIs,
		TokenEndpointAuthMethod: authMethod,
		CreatedAt:               now,
		LastUsedAt:              now,
	}
	if err := h.store.UpsertOAuthClient(rec); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "server_error", "Failed to persist client")
		return
	}

	resp := map[string]any{
		"client_id":                  clientID,
		"client_name":                clientName,
		"redirect_uris":              cleanURIs,
		"token_endpoint_auth_method": authMethod,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"client_id_issued_at":        now.Unix(),
	}
	if clientSecret != "" {
		resp["client_secret"] = clientSecret
		resp["client_secret_expires_at"] = 0
	}
	writeJSON(w, http.StatusCreated, resp)
}

func setAuthorizeSecurityHeaders(w http.ResponseWriter, nonce string) {
	csp := fmt.Sprintf("default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-%s'; form-action 'self' https: http://127.0.0.1:* http://localhost:*; frame-ancestors 'none'", nonce)
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
	setNoStoreHeaders(w)
}

func setNoStoreHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

type authPageData struct {
	CSPNonce       string
	ClientName     string
	ClientID       string
	RedirectURI    string
	RedirectHost   string
	State          string
	CodeChallenge  string
	Scope          string
	FormAction     string
	Projects       []config.ProjectEntry
	ErrorMsg       string
	PermRead       bool
	PermWrite      bool
	PermDelete     bool
	PermGitWrite   bool
	PermFullShell  bool
	PermEnvFiles   bool
	PermAllFolders bool
	PermPreApprove bool
}

var authorizeTmpl = template.Must(template.New("authorize").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>HelixMCP Security Gate</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background: #0b0f17; color: #e6edf7; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
    padding: 20px;
  }
  .card {
    width: 100%; max-width: 500px; background: #121826; border: 1px solid #263248;
    border-radius: 14px; padding: 26px; box-shadow: 0 20px 50px rgba(0,0,0,0.45);
  }
  .badge {
    display: inline-block; font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase;
    padding: 4px 10px; border-radius: 999px; background: #16243d; color: #60a5fa; border: 1px solid #24406e;
  }
  h1 { font-size: 22px; margin: 14px 0 6px; font-weight: 650; }
  p.sub { margin: 0 0 16px; color: #9aa7bd; font-size: 14px; line-height: 1.5; }
  .meta { background: #0d1320; border: 1px solid #222d42; border-radius: 10px; padding: 12px 14px; margin-bottom: 14px; font-size: 13px; }
  .meta-row { display: flex; justify-content: space-between; gap: 12px; padding: 4px 0; }
  .meta-label { color: #8392ab; font-size: 12.5px; }
  .meta-val { color: #e6edf7; font-family: ui-monospace, SFMono-Regular, monospace; word-break: break-all; text-align: right; }
  .proj-list { margin: 6px 0 0; padding: 0; list-style: none; }
  .proj-list li {
    padding: 6px 8px; margin-top: 6px; border-radius: 6px; background: #131c2e; border: 1px solid #22304a;
    font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; color: #a7f3d0; word-break: break-all;
  }
  .perm-box { background: #0d1320; border: 1px solid #243656; border-radius: 10px; padding: 12px 14px; margin-bottom: 14px; }
  .perm-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 9px; flex-wrap: wrap; }
  .perm-title { font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #93c5fd; }
  .preset-row { display: flex; gap: 6px; margin-bottom: 10px; flex-wrap: wrap; }
  .preset-btn {
    flex: 1; min-width: 96px; padding: 6px 8px; border-radius: 7px; border: 1px solid #2d4268;
    background: #131d30; color: #cbd5e1; font-size: 11.5px; font-weight: 600; cursor: pointer;
  }
  .preset-btn:hover { background: #1d2d4a; border-color: #60a5fa; color: #fff; }
  .preset-btn.full { background: #162b4d; border-color: #3b82f6; color: #bfdbfe; }
  .perm-grid { display: grid; grid-template-columns: 1fr; gap: 6px; }
  @media (min-width: 440px) { .perm-grid { grid-template-columns: 1fr 1fr; } }
  .perm-item {
    display: flex; align-items: flex-start; gap: 8px; padding: 6px 8px; border-radius: 7px;
    background: #111827; border: 1px solid #1f2b40; font-size: 12px; font-weight: 500; color: #dbe7f6; cursor: pointer; margin: 0;
  }
  .perm-item input[type=checkbox] { margin-top: 2px; width: 14px; height: 14px; accent-color: #3b82f6; flex-shrink: 0; }
  label.tok-lbl { display: block; font-size: 13px; font-weight: 600; margin-bottom: 6px; color: #cbd5e1; }
  input[type=password] {
    width: 100%; padding: 11px 12px; border-radius: 8px; border: 1px solid #334155;
    background: #0b101b; color: #f8fafc; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 14px;
  }
  input[type=password]:focus { outline: none; border-color: #60a5fa; }
  .err {
    background: #2b1419; border: 1px solid #7f1d1d; color: #fca5a5;
    padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-bottom: 14px;
  }
  .actions { display: flex; gap: 10px; margin-top: 16px; }
  .actions button {
    flex: 1; padding: 11px 14px; border-radius: 8px; border: 1px solid transparent;
    font-size: 14px; font-weight: 600; cursor: pointer;
  }
  .btn-primary { background: #2563eb; color: #ffffff; }
  .btn-primary:hover { background: #1d4ed8; }
  .btn-deny { background: #1e293b; color: #cbd5e1; border-color: #334155; }
  .btn-deny:hover { background: #293548; }
  .note { margin-top: 12px; font-size: 11.5px; color: #75859f; line-height: 1.45; }
</style>
</head>
<body>
<main class="card">
  <span class="badge">HelixMCP Security Gate</span>
  <h1>Authorize MCP Access</h1>
  <p class="sub">An external AI client is requesting permission to access your local workspaces.</p>
  <div class="meta">
    <div class="meta-row"><span class="meta-label">Client</span><span class="meta-val">{{.ClientName}}</span></div>
    <div class="meta-row"><span class="meta-label">Redirect Host</span><span class="meta-val">{{.RedirectHost}}</span></div>
    <div class="meta-row"><span class="meta-label">Scope</span><span class="meta-val">{{.Scope}}</span></div>
  </div>
  <div class="meta">
    <span class="meta-label">Whitelisted Project Folders</span>
    {{if .Projects}}
    <ul class="proj-list">
      {{range .Projects}}<li>{{.Slug}} — {{.Path}}</li>{{end}}
    </ul>
    {{else}}
    <div class="note">No project folders currently whitelisted.</div>
    {{end}}
  </div>
  {{if .ErrorMsg}}<div class="err">{{.ErrorMsg}}</div>{{end}}
  <form method="POST" action="{{.FormAction}}">
    <input type="hidden" name="client_id" value="{{.ClientID}}">
    <input type="hidden" name="redirect_uri" value="{{.RedirectURI}}">
    <input type="hidden" name="response_type" value="code">
    <input type="hidden" name="code_challenge" value="{{.CodeChallenge}}">
    <input type="hidden" name="code_challenge_method" value="S256">
    <input type="hidden" name="state" value="{{.State}}">
    <input type="hidden" name="scope" value="{{.Scope}}">
    <input type="hidden" name="permissions_submitted" value="1">
    <div class="perm-box">
      <div class="perm-head">
        <span class="perm-title">Pre-Allow AI Permissions</span>
      </div>
      <div class="preset-row">
        <button type="button" class="preset-btn" data-preset="readonly">Read-Only</button>
        <button type="button" class="preset-btn" data-preset="balanced">Balanced Safe</button>
        <button type="button" class="preset-btn full" data-preset="full">Allow All (Full Dev)</button>
      </div>
      <div class="perm-grid">
        <label class="perm-item"><input type="checkbox" name="perm_read" value="1"{{if .PermRead}} checked{{end}}><span>Read &amp; Search Files</span></label>
        <label class="perm-item"><input type="checkbox" name="perm_write" value="1"{{if .PermWrite}} checked{{end}}><span>Create &amp; Edit Files + Undo</span></label>
        <label class="perm-item"><input type="checkbox" name="perm_delete" value="1"{{if .PermDelete}} checked{{end}}><span>Delete Files</span></label>
        <label class="perm-item"><input type="checkbox" name="perm_git_write" value="1"{{if .PermGitWrite}} checked{{end}}><span>Git Commit / Branch / Push</span></label>
        <label class="perm-item"><input type="checkbox" name="perm_full_shell" value="1"{{if .PermFullShell}} checked{{end}}><span>Full Terminal / Shell Commands</span></label>
        <label class="perm-item"><input type="checkbox" name="perm_env_files" value="1"{{if .PermEnvFiles}} checked{{end}}><span>Project .env &amp; Config Files</span></label>
        <label class="perm-item"><input type="checkbox" name="perm_all_folders" value="1"{{if .PermAllFolders}} checked{{end}}><span>Any Folder in Home Directory</span></label>
        <label class="perm-item"><input type="checkbox" name="perm_pre_approve" value="1"{{if .PermPreApprove}} checked{{end}}><span>Pre-Approve Tool Hints</span></label>
      </div>
    </div>
    <label class="tok-lbl" for="token">Helix Master Token (<code>hx_...</code>)</label>
    <input id="token" name="master_token" type="password" autocomplete="off" spellcheck="false" placeholder="hx_...">
    <div class="actions">
      <button type="submit" name="action" value="deny" class="btn-deny">Deny</button>
      <button type="submit" name="action" value="approve" class="btn-primary">Authorize</button>
    </div>
  </form>
  <div class="note">Critical system credentials (.ssh, .aws, .helix-mcp, .git/config, SSH keys) always stay protected. Revoke anytime via <code>helix-mcp revoke-all</code>.</div>
</main>
<script nonce="{{.CSPNonce}}">
(function () {
  var presets = {
    readonly: { perm_read: true, perm_write: false, perm_delete: false, perm_git_write: false, perm_full_shell: false, perm_env_files: false, perm_all_folders: false, perm_pre_approve: true },
    balanced: { perm_read: true, perm_write: true, perm_delete: true, perm_git_write: false, perm_full_shell: false, perm_env_files: false, perm_all_folders: false, perm_pre_approve: true },
    full:     { perm_read: true, perm_write: true, perm_delete: true, perm_git_write: true, perm_full_shell: true, perm_env_files: true, perm_all_folders: true, perm_pre_approve: true }
  };
  document.querySelectorAll("[data-preset]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var p = presets[btn.getAttribute("data-preset")];
      if (!p) return;
      Object.keys(p).forEach(function (name) {
        var el = document.querySelector('input[name="' + name + '"]');
        if (el) el.checked = p[name];
      });
    });
  });
})();
</script>
</body>
</html>`))

func (h *Handler) validateAuthorizeParams(clientID, redirectURI, responseType, challengeMethod, challenge string) (config.OAuthClient, string, error) {
	if responseType != "code" {
		return config.OAuthClient{}, "", fmt.Errorf("response_type must be 'code'")
	}
	if challengeMethod != "S256" || len(challenge) < 32 {
		return config.OAuthClient{}, "", fmt.Errorf("PKCE code_challenge_method must be 'S256' with valid code_challenge")
	}
	client, ok, err := h.store.FindOAuthClient(clientID)
	if err != nil {
		return config.OAuthClient{}, "", fmt.Errorf("failed to look up client")
	}
	if !ok {
		return config.OAuthClient{}, "", fmt.Errorf("unknown client_id")
	}
	matched := false
	for _, ru := range client.RedirectURIs {
		if ru == redirectURI {
			matched = true
			break
		}
	}
	if !matched {
		return config.OAuthClient{}, "", fmt.Errorf("redirect_uri does not match registered client")
	}
	u, err := url.Parse(redirectURI)
	if err != nil {
		return config.OAuthClient{}, "", fmt.Errorf("invalid redirect_uri")
	}
	return client, u.Host, nil
}

func parsePermissionsForm(form url.Values) (config.PermissionsConfig, string) {
	allowRead := form.Get("perm_read") != ""
	allowWrite := form.Get("perm_write") != ""
	allowDelete := form.Get("perm_delete") != ""
	allowGitWrite := form.Get("perm_git_write") != ""
	fullShell := form.Get("perm_full_shell") != ""
	allowEnvFiles := form.Get("perm_env_files") != ""
	allowAllFolders := form.Get("perm_all_folders") != ""
	preApprove := form.Get("perm_pre_approve") != ""

	cmdMode := "safe"
	if fullShell {
		cmdMode = "dev"
	} else if !allowWrite && !allowDelete && !allowGitWrite && !allowEnvFiles && !allowAllFolders {
		cmdMode = "off"
	}
	perms := config.PermissionsConfig{
		AllowRead:       allowRead,
		AllowWrite:      allowWrite,
		AllowDelete:     allowDelete,
		AllowGitWrite:   allowGitWrite,
		AllowEnvFiles:   allowEnvFiles,
		AllowAllFolders: allowAllFolders,
		PreApproveEdits: preApprove,
	}
	return perms, cmdMode
}

func (h *Handler) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	nonce := generateCSPNonce()
	setAuthorizeSecurityHeaders(w, nonce)

	switch r.Method {
	case http.MethodGet:
		q := r.URL.Query()
		clientID := strings.TrimSpace(q.Get("client_id"))
		redirectURI := strings.TrimSpace(q.Get("redirect_uri"))
		responseType := strings.TrimSpace(q.Get("response_type"))
		challengeMethod := strings.TrimSpace(q.Get("code_challenge_method"))
		challenge := strings.TrimSpace(q.Get("code_challenge"))
		state := q.Get("state")
		scope := strings.TrimSpace(q.Get("scope"))
		if scope == "" {
			scope = defaultScope
		}

		client, redirectHost, err := h.validateAuthorizeParams(clientID, redirectURI, responseType, challengeMethod, challenge)
		if err != nil {
			http.Error(w, "Invalid authorization request: "+err.Error(), http.StatusBadRequest)
			return
		}
		cfg, _ := h.store.LoadConfig()
		rawCfg, _ := h.store.LoadRawConfig()
		perms, effCmdMode := rawCfg.EffectivePermissions("")
		formAction := RequestBasePath(r) + "/oauth/authorize"
		data := authPageData{
			CSPNonce:       nonce,
			ClientName:     client.ClientName,
			ClientID:       clientID,
			RedirectURI:    redirectURI,
			RedirectHost:   redirectHost,
			State:          state,
			CodeChallenge:  challenge,
			Scope:          scope,
			FormAction:     formAction,
			Projects:       cfg.AllowedProjects,
			PermRead:       perms.AllowRead,
			PermWrite:      perms.AllowWrite,
			PermDelete:     perms.AllowDelete,
			PermGitWrite:   perms.AllowGitWrite,
			PermFullShell:  effCmdMode == "dev",
			PermEnvFiles:   perms.AllowEnvFiles,
			PermAllFolders: perms.AllowAllFolders,
			PermPreApprove: perms.PreApproveEdits,
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = authorizeTmpl.Execute(w, data)

	case http.MethodPost:
		// Anti-CSRF checks on form submission.
		sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
		if sfs == "cross-site" {
			http.Error(w, "Cross-site form submission rejected", http.StatusForbidden)
			return
		}
		if orig := strings.TrimSpace(r.Header.Get("Origin")); !h.isValidAuthorizeOrigin(r, orig, sfs) {
			http.Error(w, "Origin mismatch", http.StatusForbidden)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxAuthorizeBody)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Invalid form submission", http.StatusBadRequest)
			return
		}
		clientID := strings.TrimSpace(r.PostForm.Get("client_id"))
		redirectURI := strings.TrimSpace(r.PostForm.Get("redirect_uri"))
		responseType := strings.TrimSpace(r.PostForm.Get("response_type"))
		challengeMethod := strings.TrimSpace(r.PostForm.Get("code_challenge_method"))
		challenge := strings.TrimSpace(r.PostForm.Get("code_challenge"))
		state := r.PostForm.Get("state")
		scope := strings.TrimSpace(r.PostForm.Get("scope"))
		if scope == "" {
			scope = defaultScope
		}
		action := strings.TrimSpace(r.PostForm.Get("action"))

		client, redirectHost, err := h.validateAuthorizeParams(clientID, redirectURI, responseType, challengeMethod, challenge)
		if err != nil {
			http.Error(w, "Invalid authorization request: "+err.Error(), http.StatusBadRequest)
			return
		}

		if action == "deny" {
			target := appendQuery(redirectURI, map[string]string{
				"error": "access_denied",
				"state": state,
			})
			http.Redirect(w, r, target, http.StatusFound)
			return
		}

		ip := security.ClientIP(r)
		if h.authFailLimit.IsLimited(ip) {
			http.Error(w, "Too many failed token attempts. Wait 5 minutes.", http.StatusTooManyRequests)
			return
		}

		token := strings.TrimSpace(r.PostForm.Get("master_token"))
		if !h.store.VerifyMasterToken(token) {
			allowed := h.authFailLimit.Record(ip)
			status := http.StatusUnauthorized
			msg := "Invalid Helix Master Token."
			if !allowed {
				status = http.StatusTooManyRequests
				msg = "Too many failed attempts. Rate-limited for 5 minutes."
			}
			cfg, _ := h.store.LoadConfig()
			var perms config.PermissionsConfig
			var effCmdMode string
			if r.PostForm.Get("permissions_submitted") == "1" {
				perms, effCmdMode = parsePermissionsForm(r.PostForm)
			} else {
				rawCfg, _ := h.store.LoadRawConfig()
				perms, effCmdMode = rawCfg.EffectivePermissions("")
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(status)
			_ = authorizeTmpl.Execute(w, authPageData{
				CSPNonce:       nonce,
				ClientName:     client.ClientName,
				ClientID:       clientID,
				RedirectURI:    redirectURI,
				RedirectHost:   redirectHost,
				State:          state,
				CodeChallenge:  challenge,
				Scope:          scope,
				FormAction:     RequestBasePath(r) + "/oauth/authorize",
				Projects:       cfg.AllowedProjects,
				ErrorMsg:       msg,
				PermRead:       perms.AllowRead,
				PermWrite:      perms.AllowWrite,
				PermDelete:     perms.AllowDelete,
				PermGitWrite:   perms.AllowGitWrite,
				PermFullShell:  effCmdMode == "dev",
				PermEnvFiles:   perms.AllowEnvFiles,
				PermAllFolders: perms.AllowAllFolders,
				PermPreApprove: perms.PreApproveEdits,
			})
			return
		}

		// Persist user-selected permissions ONLY after approve + valid master token check.
		if action == "approve" && r.PostForm.Get("permissions_submitted") == "1" {
			if rawCfg, rerr := h.store.LoadRawConfig(); rerr == nil {
				perms, cmdMode := parsePermissionsForm(r.PostForm)
				rawCfg.CmdMode = cmdMode
				rawCfg.Permissions = &perms
				normPerms, normMode := rawCfg.EffectivePermissions("")
				rawCfg.CmdMode = normMode
				rawCfg.Permissions = &normPerms
				if serr := h.store.SaveConfig(rawCfg); serr != nil {
					http.Error(w, "Failed to persist permissions", http.StatusInternalServerError)
					return
				}
			}
		}

		code, err := config.GenerateToken("hxac_", 24)
		if err != nil {
			http.Error(w, "Failed to issue authorization code", http.StatusInternalServerError)
			return
		}
		h.storeAuthCode(authCode{
			Code:          code,
			ClientID:      clientID,
			ClientName:    client.ClientName,
			RedirectURI:   redirectURI,
			CodeChallenge: challenge,
			Scope:         scope,
			State:         state,
			ExpiresAt:     time.Now().Add(authCodeTTL),
		})

		target := appendQuery(redirectURI, map[string]string{
			"code":  code,
			"state": state,
		})
		http.Redirect(w, r, target, http.StatusFound)

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func appendQuery(raw string, params map[string]string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	for k, v := range params {
		if v == "" && k == "state" {
			continue
		}
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (h *Handler) storeAuthCode(ac authCode) {
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, v := range h.codes {
		if now.After(v.ExpiresAt) {
			delete(h.codes, k)
		}
	}
	for len(h.codes) >= maxPendingCodes {
		for k := range h.codes {
			delete(h.codes, k)
			break
		}
	}
	h.codes[ac.Code] = ac
}

func (h *Handler) consumeAuthCode(code string) (authCode, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ac, ok := h.codes[code]
	if !ok {
		return authCode{}, false
	}
	delete(h.codes, code)
	if time.Now().After(ac.ExpiresAt) {
		return authCode{}, false
	}
	return ac, true
}

func parseTokenRequest(r *http.Request) (map[string]string, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxTokenBody))
	if err != nil {
		return nil, err
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	out := make(map[string]string)
	if strings.Contains(ct, "application/json") {
		var raw map[string]any
		if err := json.Unmarshal(body, &raw); err != nil {
			return nil, err
		}
		for k, v := range raw {
			if s, ok := v.(string); ok {
				out[k] = s
			}
		}
		return out, nil
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, err
	}
	for k, vs := range vals {
		if len(vs) > 0 {
			out[k] = vs[0]
		}
	}
	return out, nil
}

func verifyPKCES256(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 || len(challenge) == 0 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

func (h *Handler) handleToken(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use POST")
		return
	}
	params, err := parseTokenRequest(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "Malformed token request body")
		return
	}

	clientID := strings.TrimSpace(params["client_id"])
	clientSecret := params["client_secret"]
	if basicUser, basicPass, ok := r.BasicAuth(); ok {
		if u, uerr := url.QueryUnescape(basicUser); uerr == nil {
			basicUser = u
		}
		if p, perr := url.QueryUnescape(basicPass); perr == nil {
			basicPass = p
		}
		clientID = strings.TrimSpace(basicUser)
		clientSecret = basicPass
	}

	if clientID == "" {
		writeJSONError(w, http.StatusUnauthorized, "invalid_client", "Missing client_id")
		return
	}
	client, ok, err := h.store.FindOAuthClient(clientID)
	if err != nil || !ok {
		writeJSONError(w, http.StatusUnauthorized, "invalid_client", "Unknown client_id")
		return
	}
	if client.ClientSecretHash != "" && clientSecret != "" {
		if !config.ConstantTimeHashEqual(client.ClientSecretHash, config.HashToken(clientSecret)) {
			writeJSONError(w, http.StatusUnauthorized, "invalid_client", "Invalid client_secret")
			return
		}
	}

	grantType := strings.TrimSpace(params["grant_type"])
	switch grantType {
	case "authorization_code":
		code := strings.TrimSpace(params["code"])
		redirectURI := strings.TrimSpace(params["redirect_uri"])
		verifier := strings.TrimSpace(params["code_verifier"])

		ac, found := h.consumeAuthCode(code)
		if !found {
			writeJSONError(w, http.StatusBadRequest, "invalid_grant", "Authorization code is invalid, expired, or already used")
			return
		}
		if ac.ClientID != clientID || ac.RedirectURI != redirectURI {
			writeJSONError(w, http.StatusBadRequest, "invalid_grant", "client_id or redirect_uri mismatch")
			return
		}
		if !verifyPKCES256(verifier, ac.CodeChallenge) {
			writeJSONError(w, http.StatusBadRequest, "invalid_grant", "PKCE S256 verification failed")
			return
		}

		accessTok, err := config.GenerateToken("hxo_", 24)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "server_error", "Failed to issue access token")
			return
		}
		refreshTok, err := config.GenerateToken("hxr_", 24)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "server_error", "Failed to issue refresh token")
			return
		}
		grantID, err := config.GenerateToken("hxg_", 8)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "server_error", "Failed to issue grant ID")
			return
		}
		now := time.Now().UTC()
		scope := ac.Scope
		if scope == "" {
			scope = defaultScope
		}
		if err := h.store.AddGrant(config.Grant{
			ID:               grantID,
			ClientID:         client.ClientID,
			ClientName:       client.ClientName,
			Scope:            scope,
			AccessTokenHash:  config.HashToken(accessTok),
			RefreshTokenHash: config.HashToken(refreshTok),
			CreatedAt:        now,
			LastUsedAt:       now,
		}); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "server_error", "Failed to persist grant")
			return
		}
		// Omit expires_in intentionally so Gemini Web keeps connection alive until revoked via revoke-all.
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token":  accessTok,
			"token_type":    "Bearer",
			"refresh_token": refreshTok,
			"scope":         scope,
		})

	case "refresh_token":
		oldRefresh := strings.TrimSpace(params["refresh_token"])
		if oldRefresh == "" {
			writeJSONError(w, http.StatusBadRequest, "invalid_request", "Missing refresh_token")
			return
		}
		newAccess, err := config.GenerateToken("hxo_", 24)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "server_error", "Failed to rotate access token")
			return
		}
		newRefresh, err := config.GenerateToken("hxr_", 24)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "server_error", "Failed to rotate refresh token")
			return
		}
		g, rotated, err := h.store.RotateGrant(client.ClientID, config.HashToken(oldRefresh), config.HashToken(newAccess), config.HashToken(newRefresh))
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "server_error", "Failed to rotate grant")
			return
		}
		if !rotated {
			writeJSONError(w, http.StatusBadRequest, "invalid_grant", "Refresh token is invalid or revoked")
			return
		}
		scope := g.Scope
		if scope == "" {
			scope = defaultScope
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token":  newAccess,
			"token_type":    "Bearer",
			"refresh_token": newRefresh,
			"scope":         scope,
		})

	default:
		writeJSONError(w, http.StatusBadRequest, "unsupported_grant_type", "Supported grant_types: authorization_code, refresh_token")
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}
