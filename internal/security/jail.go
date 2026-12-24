package security

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	ErrPathEscape     = errors.New("path escapes allowed project root")
	ErrSensitivePath  = errors.New("access to sensitive file or directory is blocked")
	ErrInvalidPath    = errors.New("invalid path")
	ErrNotRegularFile = errors.New("path is not a regular file")
)

var (
	secretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`hx_[A-Za-z0-9_-]{8,}`),
		regexp.MustCompile(`hxo_[A-Za-z0-9_-]{8,}`),
		regexp.MustCompile(`hxr_[A-Za-z0-9_-]{8,}`),
		regexp.MustCompile(`hxs_[A-Za-z0-9_-]{8,}`),
		regexp.MustCompile(`hxac_[A-Za-z0-9_-]{8,}`),
		regexp.MustCompile(`ghp_[A-Za-z0-9]{16,}`),
		regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`),
		regexp.MustCompile(`sk-[A-Za-z0-9_-]{16,}`),
		regexp.MustCompile(`AIza[A-Za-z0-9_-]{20,}`),
		regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}`),
	}

	criticalDirSegments = map[string]bool{
		".ssh":        true,
		".aws":        true,
		".helix-mcp":  true,
		".gnupg":      true,
		".kube":       true,
		".ideconnect": true,
	}

	projectSecretDirSegments = map[string]bool{
		"keystores": true,
	}

	envAllowExamples = map[string]bool{
		".env.example":  true,
		".env.sample":   true,
		".env.template": true,
	}

	blockedExactNames = map[string]bool{
		".npmrc":             true,
		".pypirc":            true,
		".netrc":             true,
		".htpasswd":          true,
		"export_presets.cfg": true,
	}

	blockedExts = []string{
		".pem",
		".key",
		".p12",
		".pfx",
		".jks",
		".keystore",
		".tfstate",
	}

	sourceCodeExts = map[string]bool{
		".go":     true,
		".ts":     true,
		".tsx":    true,
		".js":     true,
		".jsx":    true,
		".mjs":    true,
		".cjs":    true,
		".py":     true,
		".php":    true,
		".dart":   true,
		".cs":     true,
		".java":   true,
		".kt":     true,
		".swift":  true,
		".rs":     true,
		".c":      true,
		".cpp":    true,
		".h":      true,
		".hpp":    true,
		".gd":     true,
		".rb":     true,
		".html":   true,
		".css":    true,
		".scss":   true,
		".vue":    true,
		".svelte": true,
		".md":     true,
		".sql":    true,
		".sh":     true,
		".ps1":    true,
	}
)

// GitDiffExcludePathspecs returns git pathspec exclusions matching blocked sensitive files.
func GitDiffExcludePathspecs() []string {
	return GitDiffExcludePathspecsWithOptions(false)
}

// GitDiffExcludePathspecsWithOptions returns git pathspec exclusions honoring allowEnvFiles.
// Critical system secret paths always stay excluded even when allowEnvFiles is true.
func GitDiffExcludePathspecsWithOptions(allowEnvFiles bool) []string {
	critical := []string{
		":(exclude,glob)**/id_rsa*",
		":(exclude,glob)id_rsa*",
		":(exclude,glob)**/id_ed25519*",
		":(exclude,glob)id_ed25519*",
		":(exclude,glob)**/id_ecdsa*",
		":(exclude,glob)id_ecdsa*",
		":(exclude,glob)**/id_dsa*",
		":(exclude,glob)id_dsa*",
		":(exclude,glob)**/.ssh/**",
		":(exclude,glob).ssh/**",
		":(exclude,glob)**/.aws/**",
		":(exclude,glob).aws/**",
		":(exclude,glob)**/.helix-mcp/**",
		":(exclude,glob).helix-mcp/**",
		":(exclude,glob)**/.gnupg/**",
		":(exclude,glob).gnupg/**",
		":(exclude,glob)**/.kube/**",
		":(exclude,glob).kube/**",
		":(exclude,glob)**/.ideconnect/**",
		":(exclude,glob).ideconnect/**",
	}
	if allowEnvFiles {
		return critical
	}
	projectSecrets := []string{
		":(exclude,glob)**/.env",
		":(exclude,glob).env",
		":(exclude,glob)**/*.env.*",
		":(exclude,glob).env.*",
		":(exclude,glob)**/*.pem",
		":(exclude,glob)*.pem",
		":(exclude,glob)**/*.key",
		":(exclude,glob)*.key",
		":(exclude,glob)**/*.p12",
		":(exclude,glob)*.p12",
		":(exclude,glob)**/*.pfx",
		":(exclude,glob)*.pfx",
		":(exclude,glob)**/*.jks",
		":(exclude,glob)*.jks",
		":(exclude,glob)**/*.keystore",
		":(exclude,glob)*.keystore",
		":(exclude,glob)**/*.tfstate",
		":(exclude,glob)*.tfstate",
		":(exclude,glob)**/*.tfstate.*",
		":(exclude,glob)*.tfstate.*",
		":(exclude,glob)**/*secret*.json",
		":(exclude,glob)*secret*.json",
		":(exclude,glob)**/*credential*.json",
		":(exclude,glob)*credential*.json",
		":(exclude,glob)**/*credential*.txt",
		":(exclude,glob)*credential*.txt",
		":(exclude,glob)**/*credential*.yml",
		":(exclude,glob)*credential*.yml",
		":(exclude,glob)**/*credential*.yaml",
		":(exclude,glob)*credential*.yaml",
		":(exclude,glob)**/*credential*.ini",
		":(exclude,glob)*credential*.ini",
		":(exclude,glob)**/*credential*.cfg",
		":(exclude,glob)*credential*.cfg",
		":(exclude,glob)**/*credential*.toml",
		":(exclude,glob)*credential*.toml",
		":(exclude,glob)**/*credential*.xml",
		":(exclude,glob)*credential*.xml",
		":(exclude,glob)**/credentials",
		":(exclude,glob)credentials",
		":(exclude,glob)**/*_credentials",
		":(exclude,glob)*_credentials",
		":(exclude,glob)**/.credentials",
		":(exclude,glob).credentials",
		":(exclude,glob)**/service-account*.json",
		":(exclude,glob)service-account*.json",
		":(exclude,glob)**/service_account*.json",
		":(exclude,glob)service_account*.json",
		":(exclude,glob)**/export_presets.cfg",
		":(exclude,glob)export_presets.cfg",
		":(exclude,glob)**/keystores/**",
		":(exclude,glob)keystores/**",
		":(exclude,glob)**/.npmrc",
		":(exclude,glob).npmrc",
		":(exclude,glob)**/.pypirc",
		":(exclude,glob).pypirc",
		":(exclude,glob)**/.netrc",
		":(exclude,glob).netrc",
		":(exclude,glob)**/.htpasswd",
		":(exclude,glob).htpasswd",
	}
	return append(projectSecrets, critical...)
}

func splitNormalizedPath(relPath string) []string {
	norm := strings.ToLower(filepath.ToSlash(filepath.Clean(relPath)))
	norm = strings.TrimPrefix(norm, "./")
	return strings.Split(norm, "/")
}

// IsCriticalSystemPath reports whether relPath targets a permanent critical secret path
// that is NEVER unlocked even when allowEnvFiles is enabled.
func IsCriticalSystemPath(relPath string) bool {
	if relPath == "" || relPath == "." {
		return false
	}
	parts := splitNormalizedPath(relPath)
	for i, seg := range parts {
		if criticalDirSegments[seg] {
			return true
		}
		if seg == ".git" && i+1 < len(parts) {
			next := parts[i+1]
			if next == "config" || next == "credentials" {
				return true
			}
		}
	}
	base := parts[len(parts)-1]
	if strings.HasPrefix(base, "id_rsa") || strings.HasPrefix(base, "id_ed25519") ||
		strings.HasPrefix(base, "id_ecdsa") || strings.HasPrefix(base, "id_dsa") {
		return true
	}
	return false
}

// IsSensitivePath checks whether a relative or slash-normalized path is blocked under default options.
func IsSensitivePath(relPath string) bool {
	return IsSensitivePathWithOptions(relPath, false)
}

// IsSensitivePathWithOptions checks whether a relative or slash-normalized path is blocked.
// Critical system secret paths remain blocked even when allowEnvFiles is true.
// Regular source code files are never blocked solely because their filename contains "credential".
func IsSensitivePathWithOptions(relPath string, allowEnvFiles bool) bool {
	if relPath == "" || relPath == "." {
		return false
	}
	if IsCriticalSystemPath(relPath) {
		return true
	}
	if allowEnvFiles {
		return false
	}
	parts := splitNormalizedPath(relPath)
	for _, seg := range parts {
		if projectSecretDirSegments[seg] {
			return true
		}
	}

	base := parts[len(parts)-1]
	if blockedExactNames[base] {
		return true
	}
	if base == ".env" {
		return true
	}
	if strings.HasPrefix(base, ".env.") && !envAllowExamples[base] {
		return true
	}
	for _, ext := range blockedExts {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	if strings.Contains(base, ".tfstate.") {
		return true
	}
	ext := strings.ToLower(filepath.Ext(base))
	if strings.Contains(base, "credential") && !sourceCodeExts[ext] {
		return true
	}
	if strings.Contains(base, "secret") && strings.HasSuffix(base, ".json") {
		return true
	}
	if (strings.HasPrefix(base, "service-account") || strings.HasPrefix(base, "service_account")) &&
		strings.HasSuffix(base, ".json") {
		return true
	}
	return false
}

// IsWithinRoot checks whether target stays strictly inside (or equal to) realRoot.
func IsWithinRoot(realRoot, target string) bool {
	rel, err := filepath.Rel(realRoot, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

// ResolveProjectRoot returns the canonical symlink-resolved directory path for root.
func ResolveProjectRoot(root string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(real)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("project root is not a directory: %s", root)
	}
	return real, nil
}

// ResolveSafePath resolves userPath relative to projectRoot with default sensitive-file blocking.
// Returns (realRoot, resolvedAbsPath, relSlashPath, error).
func ResolveSafePath(projectRoot, userPath string) (string, string, string, error) {
	return ResolveSafePathWithOptions(projectRoot, userPath, false)
}

// ResolveSafePathWithOptions resolves userPath relative to projectRoot, enforces realpath containment,
// blocks symlink escapes (including dangling symlinks), and enforces the two-tier sensitive path firewall.
// Returns (realRoot, resolvedAbsPath, relSlashPath, error).
func ResolveSafePathWithOptions(projectRoot, userPath string, allowEnvFiles bool) (string, string, string, error) {
	if strings.ContainsRune(userPath, 0) {
		return "", "", "", ErrInvalidPath
	}
	realRoot, err := ResolveProjectRoot(projectRoot)
	if err != nil {
		return "", "", "", err
	}

	cleaned := strings.TrimSpace(userPath)
	if cleaned == "" || cleaned == "." {
		return realRoot, realRoot, ".", nil
	}

	var candidate string
	if filepath.IsAbs(cleaned) {
		candidate = filepath.Clean(cleaned)
	} else {
		candidate = filepath.Clean(filepath.Join(realRoot, cleaned))
	}

	if !IsWithinRoot(realRoot, candidate) {
		return "", "", "", ErrPathEscape
	}

	lexicalRel, err := filepath.Rel(realRoot, candidate)
	if err != nil {
		return "", "", "", ErrPathEscape
	}
	if IsSensitivePathWithOptions(lexicalRel, allowEnvFiles) {
		return "", "", "", ErrSensitivePath
	}

	// Walk up to the deepest existing ancestor (handling dangling symlinks explicitly).
	existing, suffix, err := splitExistingAncestor(candidate)
	if err != nil {
		return "", "", "", err
	}

	// Check if existing itself is a symlink (even a dangling symlink fails EvalSymlinks).
	realExisting, err := filepath.EvalSymlinks(existing)
	if err != nil {
		if linfo, lerr := os.Lstat(existing); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
			return "", "", "", ErrPathEscape
		}
		return "", "", "", err
	}
	if !IsWithinRoot(realRoot, realExisting) {
		return "", "", "", ErrPathEscape
	}

	resolved := realExisting
	for _, seg := range suffix {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", "", "", ErrPathEscape
		}
		resolved = filepath.Join(resolved, seg)
	}

	if !IsWithinRoot(realRoot, resolved) {
		return "", "", "", ErrPathEscape
	}

	resolvedRel, err := filepath.Rel(realRoot, resolved)
	if err != nil {
		return "", "", "", ErrPathEscape
	}
	if IsSensitivePathWithOptions(resolvedRel, allowEnvFiles) {
		return "", "", "", ErrSensitivePath
	}

	// Check the lexical relative path one more time on symlinked paths pointing inside root.
	return realRoot, resolved, filepath.ToSlash(resolvedRel), nil
}

func splitExistingAncestor(p string) (string, []string, error) {
	cur := filepath.Clean(p)
	var suffix []string
	for {
		_, err := os.Lstat(cur)
		if err == nil {
			for i, j := 0, len(suffix)-1; i < j; i, j = i+1, j-1 {
				suffix[i], suffix[j] = suffix[j], suffix[i]
			}
			return cur, suffix, nil
		}
		if !os.IsNotExist(err) {
			return "", nil, err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", nil, ErrPathEscape
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}

// RedactSecrets masks known secret token patterns in text.
func RedactSecrets(s string) string {
	out := s
	for i, re := range secretPatterns {
		if i == len(secretPatterns)-1 {
			out = re.ReplaceAllString(out, "${1}[REDACTED]")
		} else {
			out = re.ReplaceAllString(out, "[REDACTED]")
		}
	}
	return out
}

// AuditEntry describes a single MCP tool invocation written to audit.jsonl.
// Raw file contents and tokens are NEVER stored.
type AuditEntry struct {
	Timestamp  string `json:"timestamp"`
	Client     string `json:"client"`
	Project    string `json:"project,omitempty"`
	Tool       string `json:"tool"`
	Path       string `json:"path,omitempty"`
	Allowed    bool   `json:"allowed"`
	Reason     string `json:"reason,omitempty"`
	DurationMs int64  `json:"duration_ms"`
}

// AuditLogger appends JSONL entries with 0600 permissions.
type AuditLogger struct {
	path string
	mu   sync.Mutex
}

// NewAuditLogger creates an AuditLogger targeting path.
func NewAuditLogger(path string) *AuditLogger {
	return &AuditLogger{path: path}
}

// Log appends entry atomically enough for single-process logging.
func (a *AuditLogger) Log(entry AuditEntry) {
	if a == nil || a.path == "" {
		return
	}
	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	entry.Path = RedactSecrets(entry.Path)
	entry.Reason = RedactSecrets(entry.Reason)
	entry.Client = RedactSecrets(entry.Client)

	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	line = append(line, '\n')

	a.mu.Lock()
	defer a.mu.Unlock()
	_ = os.MkdirAll(filepath.Dir(a.path), 0o700)
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(line)
	_ = f.Chmod(0o600)
	_ = f.Close()
}
