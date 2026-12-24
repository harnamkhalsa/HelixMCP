package config

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	Version            = "2.2.0"
	DefaultPort        = 39400
	DefaultTunnelName  = "helix-mcp"
	DefaultCmdMode     = "safe"
	DefaultTunnelMode  = "relay"
	DefaultRelayURL    = "https://helixmcp-relay.harnamkhalsa.workers.dev"
	DefaultStateSubdir = ".helix-mcp"
	MaxOAuthClients    = 20
	MaxBackups         = 30
)

var (
	ErrAlreadyInitialized = errors.New("already initialized")
	ErrNotInitialized     = errors.New("helix-mcp is not initialized; run 'helix-mcp init'")
	ErrInvalidSlug        = errors.New("invalid project slug")
	ErrInvalidProjectPath = errors.New("invalid project path")
	ErrProjectExists      = errors.New("project already allowed")
	ErrProjectNotFound    = errors.New("project not found")
	ErrInvalidCmdMode     = errors.New("invalid cmd mode (must be safe, dev, or off)")
	ErrInvalidTunnelMode  = errors.New("invalid tunnel mode (must be relay, custom-worker, devtunnel, quick, named, or off)")
	ErrInvalidHostname    = errors.New("invalid hostname")
	ErrInvalidRelayHandle = errors.New("invalid relay handle (must match ^[a-z0-9][a-z0-9-]{2,30}$)")
	ErrInvalidRelayURL    = errors.New("invalid relay URL (must be https:// or loopback http://)")
)

var (
	slugCleanRe = regexp.MustCompile(`[^a-z0-9]+`)
	hostnameRe  = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)
	hostPortRe  = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?(:[0-9]{1,5})?$`)
	handleRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,30}$`)
	basePathRe  = regexp.MustCompile(`^/u/[a-z0-9][a-z0-9-]{2,30}$`)
)

// ProjectEntry represents a whitelisted project directory.
type ProjectEntry struct {
	Slug string `json:"slug"`
	Path string `json:"path"`
}

// PermissionsConfig defines granular AI capability permissions persisted in config.json.
type PermissionsConfig struct {
	Preset          string `json:"preset"`            // "readonly", "balanced", "full", "custom"
	AllowRead       bool   `json:"allow_read"`        // list/read/search/git_status/diff/log
	AllowWrite      bool   `json:"allow_write"`       // write_file, edit_file, undo_last_edit
	AllowDelete     bool   `json:"allow_delete"`      // delete_file
	AllowGitWrite   bool   `json:"allow_git_write"`   // git add/commit/branch/checkout/switch/stash/pull/push
	AllowEnvFiles   bool   `json:"allow_env_files"`   // project .env, export_presets.cfg, project config secrets
	AllowAllFolders bool   `json:"allow_all_folders"` // access any folder under user's $HOME without manual whitelist
	PreApproveEdits bool   `json:"pre_approve_edits"` // set destructiveHint=false on pre-approved tools for AI clients
}

// Config holds persisted server configuration (config.json).
type Config struct {
	AllowedProjects    []ProjectEntry     `json:"allowed_projects"`
	AutoVSCode         *bool              `json:"auto_vscode,omitempty"`
	VSCodeStoragePath  string             `json:"vscode_storage_path,omitempty"`
	Port               int                `json:"port"`
	TunnelMode         string             `json:"tunnel_mode"`
	TunnelName         string             `json:"tunnel_name"`
	CloudflareHostname string             `json:"cloudflare_hostname,omitempty"`
	RelayURL           string             `json:"relay_url,omitempty"`
	RelayHandle        string             `json:"relay_handle,omitempty"`
	RelaySecret        string             `json:"relay_secret,omitempty"`
	DevTunnelID        string             `json:"devtunnel_id,omitempty"`
	CmdMode            string             `json:"cmd_mode"`
	Permissions        *PermissionsConfig `json:"permissions,omitempty"`
}

func computePermissionsPreset(p PermissionsConfig, cmdMode string) string {
	if p.AllowRead && !p.AllowWrite && !p.AllowDelete && !p.AllowGitWrite && !p.AllowEnvFiles && !p.AllowAllFolders && cmdMode == "off" {
		return "readonly"
	}
	if p.AllowRead && p.AllowWrite && p.AllowDelete && !p.AllowGitWrite && !p.AllowEnvFiles && !p.AllowAllFolders && cmdMode == "safe" {
		return "balanced"
	}
	if p.AllowRead && p.AllowWrite && p.AllowDelete && p.AllowGitWrite && p.AllowEnvFiles && p.AllowAllFolders && cmdMode == "dev" {
		return "full"
	}
	return "custom"
}

// DefaultPermissions returns backward-compatible default permissions (balanced).
func DefaultPermissions(cmdMode string) PermissionsConfig {
	effMode := strings.TrimSpace(cmdMode)
	if err := ValidateCmdMode(effMode); err != nil {
		effMode = DefaultCmdMode
	}
	p := PermissionsConfig{
		AllowRead:       true,
		AllowWrite:      true,
		AllowDelete:     true,
		AllowGitWrite:   false,
		AllowEnvFiles:   false,
		AllowAllFolders: false,
		PreApproveEdits: true,
	}
	p.Preset = computePermissionsPreset(p, effMode)
	return p
}

// PresetPermissions expands a named preset ("readonly", "balanced", or "full") into permissions and cmdMode.
func PresetPermissions(preset string) (PermissionsConfig, string, error) {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "readonly":
		return PermissionsConfig{
			Preset:          "readonly",
			AllowRead:       true,
			AllowWrite:      false,
			AllowDelete:     false,
			AllowGitWrite:   false,
			AllowEnvFiles:   false,
			AllowAllFolders: false,
			PreApproveEdits: true,
		}, "off", nil
	case "balanced":
		return PermissionsConfig{
			Preset:          "balanced",
			AllowRead:       true,
			AllowWrite:      true,
			AllowDelete:     true,
			AllowGitWrite:   false,
			AllowEnvFiles:   false,
			AllowAllFolders: false,
			PreApproveEdits: true,
		}, "safe", nil
	case "full":
		return PermissionsConfig{
			Preset:          "full",
			AllowRead:       true,
			AllowWrite:      true,
			AllowDelete:     true,
			AllowGitWrite:   true,
			AllowEnvFiles:   true,
			AllowAllFolders: true,
			PreApproveEdits: true,
		}, "dev", nil
	default:
		return PermissionsConfig{}, "", fmt.Errorf("invalid permissions preset %q (must be readonly, balanced, or full)", preset)
	}
}

// EffectivePermissions returns normalized permissions and effective cmdMode (honoring cmdModeOverride when valid).
func (c Config) EffectivePermissions(cmdModeOverride string) (PermissionsConfig, string) {
	effMode := strings.TrimSpace(cmdModeOverride)
	if err := ValidateCmdMode(effMode); err != nil {
		effMode = strings.TrimSpace(c.CmdMode)
		if err := ValidateCmdMode(effMode); err != nil {
			effMode = DefaultCmdMode
		}
	}
	var p PermissionsConfig
	if c.Permissions != nil {
		p = *c.Permissions
	} else {
		p = DefaultPermissions(effMode)
	}
	p.Preset = computePermissionsPreset(p, effMode)
	return p, effMode
}

// Grant represents an active OAuth 2.1 token pair stored as SHA-256 hashes only.
type Grant struct {
	ID               string    `json:"id"`
	ClientID         string    `json:"client_id"`
	ClientName       string    `json:"client_name"`
	Scope            string    `json:"scope"`
	AccessTokenHash  string    `json:"access_token_hash"`
	RefreshTokenHash string    `json:"refresh_token_hash"`
	CreatedAt        time.Time `json:"created_at"`
	LastUsedAt       time.Time `json:"last_used_at"`
	Revoked          bool      `json:"revoked,omitempty"`
}

// AuthState holds hashed credentials (auth.json).
type AuthState struct {
	MasterTokenHash string  `json:"master_token_hash"`
	Grants          []Grant `json:"grants"`
}

// OAuthClient holds a dynamically registered OAuth client (oauth.json).
type OAuthClient struct {
	ClientID                string    `json:"client_id"`
	ClientSecretHash        string    `json:"client_secret_hash,omitempty"`
	ClientName              string    `json:"client_name"`
	RedirectURIs            []string  `json:"redirect_uris"`
	TokenEndpointAuthMethod string    `json:"token_endpoint_auth_method"`
	CreatedAt               time.Time `json:"created_at"`
	LastUsedAt              time.Time `json:"last_used_at"`
}

// OAuthState stores registered OAuth clients (oauth.json).
type OAuthState struct {
	Clients []OAuthClient `json:"clients"`
}

// RuntimeStatus tracks the active serve daemon state (status.json).
type RuntimeStatus struct {
	PID         int       `json:"pid"`
	Port        int       `json:"port"`
	PublicURL   string    `json:"public_url,omitempty"`
	MCPEndpoint string    `json:"mcp_endpoint,omitempty"`
	StartedAt   time.Time `json:"started_at"`
	TunnelMode  string    `json:"tunnel_mode"`
	TunnelState string    `json:"tunnel_state,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	RelayHandle string    `json:"relay_handle,omitempty"`
	CmdMode     string    `json:"cmd_mode"`
	Version     string    `json:"version"`
}

// Store provides thread-safe, modtime-aware persistence over the state dir.
type Store struct {
	dir string
	mu  sync.Mutex

	configMod  time.Time
	configSize int64
	config     Config

	authMod  time.Time
	authSize int64
	auth     AuthState

	oauthMod  time.Time
	oauthSize int64
	oauth     OAuthState
}

// DefaultStateDir returns $HELIX_MCP_HOME or ~/.helix-mcp.
func DefaultStateDir() string {
	if env := strings.TrimSpace(os.Getenv("HELIX_MCP_HOME")); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(os.TempDir(), DefaultStateSubdir)
	}
	return filepath.Join(home, DefaultStateSubdir)
}

// NewStore returns a Store rooted at dir (creating dir with 0700 if absent).
func NewStore(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultStateDir()
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(abs, 0o700)
	backupsDir := filepath.Join(abs, "backups")
	if err := os.MkdirAll(backupsDir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: abs}, nil
}

func (s *Store) Dir() string        { return s.dir }
func (s *Store) ConfigPath() string { return filepath.Join(s.dir, "config.json") }
func (s *Store) AuthPath() string   { return filepath.Join(s.dir, "auth.json") }
func (s *Store) TokenPath() string  { return filepath.Join(s.dir, "master.token") }
func (s *Store) OAuthPath() string  { return filepath.Join(s.dir, "oauth.json") }
func (s *Store) StatusPath() string { return filepath.Join(s.dir, "status.json") }
func (s *Store) AuditPath() string  { return filepath.Join(s.dir, "audit.jsonl") }
func (s *Store) BackupsDir() string { return filepath.Join(s.dir, "backups") }
func (s *Store) BinDir() string     { return filepath.Join(s.dir, "bin") }

// IsInitialized reports whether config.json and auth.json already exist.
func (s *Store) IsInitialized() bool {
	if _, err := os.Stat(s.ConfigPath()); err != nil {
		return false
	}
	if _, err := os.Stat(s.AuthPath()); err != nil {
		return false
	}
	return true
}

// HashToken returns hex-encoded SHA-256 of raw token.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// ConstantTimeHashEqual compares two SHA-256 hex digests in constant time.
func ConstantTimeHashEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// GenerateToken returns prefix + hex-encoded randomBytes bytes.
func GenerateToken(prefix string, randomBytes int) (string, error) {
	b := make([]byte, randomBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b), nil
}

// GenerateRelayHandle returns a random relay handle matching ^u-[0-9a-f]{8}$.
func GenerateRelayHandle() (string, error) {
	return GenerateToken("u-", 4)
}

// GenerateRelaySecret returns a 48-hex-char relay ownership secret.
func GenerateRelaySecret() (string, error) {
	return GenerateToken("", 24)
}

// Slugify produces a clean lowercase slug for a project path.
func Slugify(p string) string {
	base := strings.ToLower(filepath.Base(filepath.Clean(p)))
	slug := slugCleanRe.ReplaceAllString(base, "-")
	slug = strings.Trim(slug, "-")
	if slug == "" {
		slug = "project"
	}
	if len(slug) > 48 {
		slug = strings.Trim(slug[:48], "-")
	}
	return slug
}

// ValidateHostname checks a bare DNS hostname (no scheme, path, or port).
func ValidateHostname(h string) bool {
	h = strings.TrimSpace(h)
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	return hostnameRe.MatchString(h)
}

// ValidateHostHeader checks a Host or X-Forwarded-Host header value.
func ValidateHostHeader(h string) bool {
	h = strings.TrimSpace(h)
	if len(h) == 0 || len(h) > 259 {
		return false
	}
	return hostPortRe.MatchString(h)
}

// ValidateRelayHandle checks ^[a-z0-9][a-z0-9-]{2,30}$.
func ValidateRelayHandle(h string) bool {
	return handleRe.MatchString(strings.TrimSpace(h))
}

// ValidateBasePath checks ^/u/[a-z0-9][a-z0-9-]{2,30}$.
func ValidateBasePath(bp string) bool {
	return basePathRe.MatchString(bp)
}

// ExtractBasePath splits /u/<handle>/<rest> when <handle> is valid.
// Returns ("", p) if p does not start with a valid /u/<handle> prefix.
func ExtractBasePath(p string) (string, string) {
	if !strings.HasPrefix(p, "/u/") {
		return "", p
	}
	rem := strings.TrimPrefix(p, "/u/")
	if rem == "" {
		return "", p
	}
	var handle, rest string
	if idx := strings.IndexByte(rem, '/'); idx >= 0 {
		handle = rem[:idx]
		rest = rem[idx:]
	} else {
		handle = rem
		rest = "/"
	}
	if !ValidateRelayHandle(handle) {
		return "", p
	}
	return "/u/" + handle, rest
}

// ValidateRelayURL validates an https:// relay worker URL (or loopback http:// for local tests).
func ValidateRelayURL(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 512 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return ValidateHostHeader(u.Host)
	case "http":
		hn := strings.ToLower(u.Hostname())
		return (hn == "127.0.0.1" || hn == "localhost" || hn == "::1") && u.Host != ""
	default:
		return false
	}
}

// ValidateCmdMode validates safe/dev/off.
func ValidateCmdMode(mode string) error {
	switch mode {
	case "safe", "dev", "off":
		return nil
	default:
		return ErrInvalidCmdMode
	}
}

// ValidateTunnelMode validates relay/custom-worker/devtunnel/quick/named/off.
func ValidateTunnelMode(mode string) error {
	switch mode {
	case "relay", "custom-worker", "devtunnel", "quick", "named", "off":
		return nil
	default:
		return ErrInvalidTunnelMode
	}
}

// AtomicWriteFile writes data with perm permissions using temp file + fsync + rename.
func AtomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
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
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (s *Store) loadConfigLocked() (Config, error) {
	info, err := os.Stat(s.ConfigPath())
	if err != nil {
		if os.IsNotExist(err) {
			return Config{}, ErrNotInitialized
		}
		return Config{}, err
	}
	if !s.configMod.IsZero() && info.ModTime().Equal(s.configMod) && info.Size() == s.configSize {
		return cloneConfig(s.config), nil
	}
	data, err := os.ReadFile(s.ConfigPath())
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config.json: %w", err)
	}
	if cfg.Port <= 0 {
		cfg.Port = DefaultPort
	}
	if cfg.TunnelMode == "" {
		cfg.TunnelMode = DefaultTunnelMode
	}
	if cfg.TunnelName == "" {
		cfg.TunnelName = DefaultTunnelName
	}
	if cfg.CmdMode == "" {
		cfg.CmdMode = DefaultCmdMode
	}
	s.config = cfg
	s.configMod = info.ModTime()
	s.configSize = info.Size()
	return cloneConfig(cfg), nil
}

func cloneConfig(c Config) Config {
	out := c
	if c.AllowedProjects != nil {
		out.AllowedProjects = make([]ProjectEntry, len(c.AllowedProjects))
		copy(out.AllowedProjects, c.AllowedProjects)
	}
	if c.AutoVSCode != nil {
		v := *c.AutoVSCode
		out.AutoVSCode = &v
	}
	if c.Permissions != nil {
		p := *c.Permissions
		out.Permissions = &p
	}
	return out
}

func (s *Store) saveConfigLocked(cfg Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := AtomicWriteFile(s.ConfigPath(), data, 0o600); err != nil {
		return err
	}
	if info, err := os.Stat(s.ConfigPath()); err == nil {
		s.configMod = info.ModTime()
		s.configSize = info.Size()
	}
	s.config = cloneConfig(cfg)
	return nil
}

func (s *Store) loadAuthLocked() (AuthState, error) {
	info, err := os.Stat(s.AuthPath())
	if err != nil {
		if os.IsNotExist(err) {
			return AuthState{}, ErrNotInitialized
		}
		return AuthState{}, err
	}
	if !s.authMod.IsZero() && info.ModTime().Equal(s.authMod) && info.Size() == s.authSize {
		return cloneAuth(s.auth), nil
	}
	data, err := os.ReadFile(s.AuthPath())
	if err != nil {
		return AuthState{}, err
	}
	var st AuthState
	if err := json.Unmarshal(data, &st); err != nil {
		return AuthState{}, fmt.Errorf("parse auth.json: %w", err)
	}
	s.auth = st
	s.authMod = info.ModTime()
	s.authSize = info.Size()
	return cloneAuth(st), nil
}

func cloneAuth(a AuthState) AuthState {
	out := a
	if a.Grants != nil {
		out.Grants = make([]Grant, len(a.Grants))
		copy(out.Grants, a.Grants)
	}
	return out
}

func (s *Store) saveAuthLocked(st AuthState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := AtomicWriteFile(s.AuthPath(), data, 0o600); err != nil {
		return err
	}
	if info, err := os.Stat(s.AuthPath()); err == nil {
		s.authMod = info.ModTime()
		s.authSize = info.Size()
	}
	s.auth = cloneAuth(st)
	return nil
}

func (s *Store) loadOAuthLocked() (OAuthState, error) {
	info, err := os.Stat(s.OAuthPath())
	if err != nil {
		if os.IsNotExist(err) {
			return OAuthState{}, nil
		}
		return OAuthState{}, err
	}
	if !s.oauthMod.IsZero() && info.ModTime().Equal(s.oauthMod) && info.Size() == s.oauthSize {
		return cloneOAuth(s.oauth), nil
	}
	data, err := os.ReadFile(s.OAuthPath())
	if err != nil {
		return OAuthState{}, err
	}
	var st OAuthState
	if err := json.Unmarshal(data, &st); err != nil {
		return OAuthState{}, fmt.Errorf("parse oauth.json: %w", err)
	}
	s.oauth = st
	s.oauthMod = info.ModTime()
	s.oauthSize = info.Size()
	return cloneOAuth(st), nil
}

func cloneOAuth(o OAuthState) OAuthState {
	out := o
	if o.Clients != nil {
		out.Clients = make([]OAuthClient, len(o.Clients))
		for i, c := range o.Clients {
			cp := c
			if c.RedirectURIs != nil {
				cp.RedirectURIs = append([]string(nil), c.RedirectURIs...)
			}
			out.Clients[i] = cp
		}
	}
	return out
}

func (s *Store) saveOAuthLocked(st OAuthState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := AtomicWriteFile(s.OAuthPath(), data, 0o600); err != nil {
		return err
	}
	if info, err := os.Stat(s.OAuthPath()); err == nil {
		s.oauthMod = info.ModTime()
		s.oauthSize = info.Size()
	}
	s.oauth = cloneOAuth(st)
	return nil
}

// Init creates config.json, auth.json, master.token, and oauth.json if missing.
// Returns the raw master token (newly created or existing) and whether it was newly created.
func (s *Store) Init(allowPaths []string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var cfg Config
	if existing, err := s.loadConfigLocked(); err == nil {
		cfg = existing
	} else if errors.Is(err, ErrNotInitialized) {
		cfg = Config{
			AllowedProjects: []ProjectEntry{},
			Port:            DefaultPort,
			TunnelMode:      DefaultTunnelMode,
			TunnelName:      DefaultTunnelName,
			CmdMode:         DefaultCmdMode,
		}
	} else {
		return "", false, err
	}

	for _, p := range allowPaths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if err := addProjectToConfig(&cfg, p); err != nil && !errors.Is(err, ErrProjectExists) {
			return "", false, err
		}
	}
	if err := s.saveConfigLocked(cfg); err != nil {
		return "", false, err
	}

	createdToken := false
	var rawToken string
	if b, err := os.ReadFile(s.TokenPath()); err == nil {
		rawToken = strings.TrimSpace(string(b))
	}
	if rawToken == "" || !strings.HasPrefix(rawToken, "hx_") {
		tok, err := GenerateToken("hx_", 24) // 48 hex chars
		if err != nil {
			return "", false, err
		}
		rawToken = tok
		createdToken = true
		if err := AtomicWriteFile(s.TokenPath(), []byte(rawToken+"\n"), 0o600); err != nil {
			return "", false, err
		}
	}

	auth, err := s.loadAuthLocked()
	if err != nil && !errors.Is(err, ErrNotInitialized) {
		return "", false, err
	}
	wantHash := HashToken(rawToken)
	if createdToken || auth.MasterTokenHash == "" {
		auth.MasterTokenHash = wantHash
		if createdToken {
			auth.Grants = nil
		}
		if err := s.saveAuthLocked(auth); err != nil {
			return "", false, err
		}
	}

	if _, err := os.Stat(s.OAuthPath()); os.IsNotExist(err) {
		if err := s.saveOAuthLocked(OAuthState{Clients: []OAuthClient{}}); err != nil {
			return "", false, err
		}
	}
	return rawToken, createdToken, nil
}

// EnsureRelayCreds ensures RelayURL, RelayHandle, and RelaySecret are populated in config.json.
func (s *Store) EnsureRelayCreds() (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadConfigLocked()
	if err != nil {
		return Config{}, err
	}
	changed := false
	if strings.TrimSpace(cfg.RelayURL) == "" {
		cfg.RelayURL = DefaultRelayURL
		changed = true
	}
	if strings.TrimSpace(cfg.RelayHandle) == "" {
		h, herr := GenerateRelayHandle()
		if herr != nil {
			return Config{}, herr
		}
		cfg.RelayHandle = h
		changed = true
	}
	if strings.TrimSpace(cfg.RelaySecret) == "" {
		sec, serr := GenerateRelaySecret()
		if serr != nil {
			return Config{}, serr
		}
		cfg.RelaySecret = sec
		changed = true
	}
	if changed {
		if err := s.saveConfigLocked(cfg); err != nil {
			return Config{}, err
		}
	}
	return cloneConfig(cfg), nil
}

func resolveProjectDir(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", ErrInvalidProjectPath
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", ErrInvalidProjectPath
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidProjectPath, err)
	}
	info, err := os.Stat(real)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("%w: not a directory: %s", ErrInvalidProjectPath, real)
	}
	return real, nil
}

func addProjectToConfig(cfg *Config, p string) error {
	real, err := resolveProjectDir(p)
	if err != nil {
		return err
	}
	for _, existing := range cfg.AllowedProjects {
		if existing.Path == real {
			return ErrProjectExists
		}
	}
	baseSlug := Slugify(real)
	slug := baseSlug
	for i := 2; ; i++ {
		conflict := false
		for _, existing := range cfg.AllowedProjects {
			if existing.Slug == slug {
				conflict = true
				break
			}
		}
		if !conflict {
			break
		}
		slug = fmt.Sprintf("%s-%d", baseSlug, i)
	}
	cfg.AllowedProjects = append(cfg.AllowedProjects, ProjectEntry{Slug: slug, Path: real})
	return nil
}

// LoadRawConfig returns the persisted config.json without merging auto-detected VS Code folders.
func (s *Store) LoadRawConfig() (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadConfigLocked()
}

// LoadConfig returns the current config.json (reloaded on modtime/size change),
// dynamically prepending active Visual Studio Code project folders when AutoVSCode is enabled.
func (s *Store) LoadConfig() (Config, error) {
	s.mu.Lock()
	cfg, err := s.loadConfigLocked()
	s.mu.Unlock()
	if err != nil {
		return Config{}, err
	}
	return s.withAutoVSCodeProjects(cfg), nil
}

func (s *Store) withAutoVSCodeProjects(cfg Config) Config {
	autoOn := true
	if cfg.AutoVSCode != nil {
		autoOn = *cfg.AutoVSCode
	}
	if !autoOn {
		return cfg
	}

	home, herr := os.UserHomeDir()
	if herr != nil || home == "" {
		return cfg
	}
	homeReal := filepath.Clean(home)
	if hr, rerr := filepath.EvalSymlinks(home); rerr == nil {
		homeReal = hr
	}

	var storagePaths []string
	if strings.TrimSpace(cfg.VSCodeStoragePath) != "" {
		storagePaths = []string{strings.TrimSpace(cfg.VSCodeStoragePath)}
	} else if s.dir == DefaultStateDir() {
		storagePaths = vscodeStoragePaths(home)
	}
	if len(storagePaths) == 0 {
		return cfg
	}

	var detectedPaths []string
	seenReal := make(map[string]bool)
	addCandidateURI := func(rawURI string) {
		real, ok := parseFileURIToRealDir(homeReal, rawURI)
		if !ok || seenReal[real] {
			return
		}
		seenReal[real] = true
		detectedPaths = append(detectedPaths, real)
	}

	for _, sp := range storagePaths {
		b, err := os.ReadFile(sp)
		if err != nil {
			continue
		}
		var doc struct {
			WindowsState struct {
				LastActiveWindow struct {
					Folder string `json:"folder"`
				} `json:"lastActiveWindow"`
				OpenedWindows []struct {
					Folder string `json:"folder"`
				} `json:"openedWindows"`
			} `json:"windowsState"`
		}
		if json.Unmarshal(b, &doc) != nil {
			continue
		}
		addCandidateURI(doc.WindowsState.LastActiveWindow.Folder)
		for _, w := range doc.WindowsState.OpenedWindows {
			addCandidateURI(w.Folder)
		}
	}

	// Also check most recently active workspaceStorage/*/state.vscdb.
	if s.dir == DefaultStateDir() && strings.TrimSpace(cfg.VSCodeStoragePath) == "" {
		cands := scanWorkspaceStorageCandidates(homeReal, vscodeWorkspaceStorageRoots(home))
		var freshPaths []string
		for i, c := range cands {
			if i == 0 && time.Since(c.modTime) < 15*time.Minute {
				freshPaths = append(freshPaths, c.folderReal)
			} else if !seenReal[c.folderReal] && i < 3 {
				seenReal[c.folderReal] = true
				detectedPaths = append(detectedPaths, c.folderReal)
			}
		}
		if len(freshPaths) > 0 {
			reordered := make([]string, 0, len(detectedPaths)+1)
			reordered = append(reordered, freshPaths[0])
			for _, dp := range detectedPaths {
				if dp != freshPaths[0] {
					reordered = append(reordered, dp)
				}
			}
			detectedPaths = reordered
		}
	}

	if len(detectedPaths) == 0 {
		return cfg
	}

	pathToExistingSlug := make(map[string]string, len(cfg.AllowedProjects))
	for _, p := range cfg.AllowedProjects {
		pathToExistingSlug[p.Path] = p.Slug
	}
	merged := make([]ProjectEntry, 0, len(detectedPaths)+len(cfg.AllowedProjects))
	usedSlugs := make(map[string]bool)
	usedPaths := make(map[string]bool)

	appendUnique := func(realPath string, preferredSlug string) {
		if usedPaths[realPath] {
			return
		}
		baseSlug := preferredSlug
		if baseSlug == "" {
			baseSlug = Slugify(realPath)
		}
		slug := baseSlug
		for i := 2; usedSlugs[slug]; i++ {
			slug = fmt.Sprintf("%s-%d", baseSlug, i)
		}
		usedSlugs[slug] = true
		usedPaths[realPath] = true
		merged = append(merged, ProjectEntry{Slug: slug, Path: realPath})
	}

	for _, dp := range detectedPaths {
		appendUnique(dp, pathToExistingSlug[dp])
	}
	for _, ep := range cfg.AllowedProjects {
		appendUnique(ep.Path, ep.Slug)
	}
	cfg.AllowedProjects = merged
	return cfg
}

// SaveConfig persists cfg atomically.
func (s *Store) SaveConfig(cfg Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveConfigLocked(cfg)
}

// AddProject whitelists a directory and returns the new entry.
func (s *Store) AddProject(p string) (ProjectEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadConfigLocked()
	if err != nil {
		return ProjectEntry{}, err
	}
	if err := addProjectToConfig(&cfg, p); err != nil {
		return ProjectEntry{}, err
	}
	if err := s.saveConfigLocked(cfg); err != nil {
		return ProjectEntry{}, err
	}
	return cfg.AllowedProjects[len(cfg.AllowedProjects)-1], nil
}

// RemoveProject removes a project by real path or slug.
func (s *Store) RemoveProject(target string) (ProjectEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadConfigLocked()
	if err != nil {
		return ProjectEntry{}, err
	}
	absTarget := target
	if a, err := filepath.Abs(target); err == nil {
		if r, err := filepath.EvalSymlinks(a); err == nil {
			absTarget = r
		} else {
			absTarget = a
		}
	}
	for i, pr := range cfg.AllowedProjects {
		if pr.Path == absTarget || pr.Path == target || pr.Slug == target {
			cfg.AllowedProjects = append(cfg.AllowedProjects[:i], cfg.AllowedProjects[i+1:]...)
			if err := s.saveConfigLocked(cfg); err != nil {
				return ProjectEntry{}, err
			}
			return pr, nil
		}
	}
	return ProjectEntry{}, ErrProjectNotFound
}

// ReadMasterToken reads master.token from disk.
func (s *Store) ReadMasterToken() (string, error) {
	b, err := os.ReadFile(s.TokenPath())
	if err != nil {
		if os.IsNotExist(err) {
			return "", ErrNotInitialized
		}
		return "", err
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", ErrNotInitialized
	}
	return tok, nil
}

// RotateMasterToken replaces master.token, updates its SHA-256 hash in auth.json, and revokes all OAuth grants.
func (s *Store) RotateMasterToken() (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	auth, err := s.loadAuthLocked()
	if err != nil {
		return "", 0, err
	}
	tok, err := GenerateToken("hx_", 24)
	if err != nil {
		return "", 0, err
	}
	revoked := len(auth.Grants)
	auth.MasterTokenHash = HashToken(tok)
	auth.Grants = nil
	if err := AtomicWriteFile(s.TokenPath(), []byte(tok+"\n"), 0o600); err != nil {
		return "", 0, err
	}
	if err := s.saveAuthLocked(auth); err != nil {
		return "", 0, err
	}
	return tok, revoked, nil
}

// VerifyMasterToken performs a constant-time SHA-256 check against auth.json.
func (s *Store) VerifyMasterToken(raw string) bool {
	if !strings.HasPrefix(raw, "hx_") || len(raw) < 16 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	auth, err := s.loadAuthLocked()
	if err != nil || auth.MasterTokenHash == "" {
		return false
	}
	return ConstantTimeHashEqual(auth.MasterTokenHash, HashToken(raw))
}

// VerifyBearerToken checks raw against either master token or active OAuth access token hashes.
// Returns (clientLabel, isMaster, ok).
func (s *Store) VerifyBearerToken(raw string) (string, bool, bool) {
	if len(raw) < 16 {
		return "", false, false
	}
	hash := HashToken(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	auth, err := s.loadAuthLocked()
	if err != nil {
		return "", false, false
	}
	if auth.MasterTokenHash != "" && ConstantTimeHashEqual(auth.MasterTokenHash, hash) {
		return "master", true, true
	}
	for i := range auth.Grants {
		g := &auth.Grants[i]
		if g.Revoked {
			continue
		}
		if g.AccessTokenHash != "" && ConstantTimeHashEqual(g.AccessTokenHash, hash) {
			name := g.ClientName
			if name == "" {
				name = g.ClientID
			}
			return name, false, true
		}
	}
	return "", false, false
}

// AddGrant persists a new OAuth grant atomically.
func (s *Store) AddGrant(g Grant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	auth, err := s.loadAuthLocked()
	if err != nil {
		return err
	}
	active := make([]Grant, 0, len(auth.Grants)+1)
	for _, existing := range auth.Grants {
		if !existing.Revoked {
			active = append(active, existing)
		}
	}
	if len(active) >= 50 {
		active = active[len(active)-49:]
	}
	active = append(active, g)
	auth.Grants = active
	return s.saveAuthLocked(auth)
}

// RotateGrant atomically exchanges refreshTokenHash for new access/refresh hashes.
func (s *Store) RotateGrant(clientID, oldRefreshHash, newAccessHash, newRefreshHash string) (Grant, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	auth, err := s.loadAuthLocked()
	if err != nil {
		return Grant{}, false, err
	}
	for i := range auth.Grants {
		g := &auth.Grants[i]
		if g.Revoked || g.ClientID != clientID {
			continue
		}
		if ConstantTimeHashEqual(g.RefreshTokenHash, oldRefreshHash) {
			g.AccessTokenHash = newAccessHash
			g.RefreshTokenHash = newRefreshHash
			g.LastUsedAt = time.Now().UTC()
			cp := *g
			if err := s.saveAuthLocked(auth); err != nil {
				return Grant{}, false, err
			}
			return cp, true, nil
		}
	}
	return Grant{}, false, nil
}

// RevokeAllGrants removes all active OAuth access and refresh tokens immediately.
func (s *Store) RevokeAllGrants() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	auth, err := s.loadAuthLocked()
	if err != nil {
		return 0, err
	}
	count := 0
	for _, g := range auth.Grants {
		if !g.Revoked {
			count++
		}
	}
	auth.Grants = nil
	if err := s.saveAuthLocked(auth); err != nil {
		return 0, err
	}
	return count, nil
}

// LoadAuth returns a copy of AuthState.
func (s *Store) LoadAuth() (AuthState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadAuthLocked()
}

// LoadOAuth returns a copy of OAuthState.
func (s *Store) LoadOAuth() (OAuthState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadOAuthLocked()
}

// UpsertOAuthClient appends client, evicting oldest entries beyond MaxOAuthClients (LRU).
func (s *Store) UpsertOAuthClient(c OAuthClient) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadOAuthLocked()
	if err != nil {
		return err
	}
	filtered := make([]OAuthClient, 0, len(st.Clients)+1)
	for _, existing := range st.Clients {
		if existing.ClientID != c.ClientID {
			filtered = append(filtered, existing)
		}
	}
	filtered = append(filtered, c)
	if len(filtered) > MaxOAuthClients {
		filtered = filtered[len(filtered)-MaxOAuthClients:]
	}
	st.Clients = filtered
	return s.saveOAuthLocked(st)
}

// FindOAuthClient looks up a client.
func (s *Store) FindOAuthClient(clientID string) (OAuthClient, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadOAuthLocked()
	if err != nil {
		return OAuthClient{}, false, err
	}
	for _, c := range st.Clients {
		if c.ClientID == clientID {
			return c, true, nil
		}
	}
	return OAuthClient{}, false, nil
}

// WriteStatus writes status.json atomically with 0600 mode.
func (s *Store) WriteStatus(st RuntimeStatus) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return AtomicWriteFile(s.StatusPath(), data, 0o600)
}

// ReadStatus reads status.json if present.
func (s *Store) ReadStatus() (RuntimeStatus, error) {
	data, err := os.ReadFile(s.StatusPath())
	if err != nil {
		return RuntimeStatus{}, err
	}
	var st RuntimeStatus
	if err := json.Unmarshal(data, &st); err != nil {
		return RuntimeStatus{}, err
	}
	return st, nil
}
