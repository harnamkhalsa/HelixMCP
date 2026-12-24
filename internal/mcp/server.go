package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"helixmcp/internal/config"
	"helixmcp/internal/oauth"
	"helixmcp/internal/security"
)

const maxMCPBodyBytes = 4 * 1024 * 1024 // 4MB

// Server implements the HelixMCP Streamable HTTP + OAuth 2.1 router.
type Server struct {
	store           *config.Store
	oauth           *oauth.Handler
	backups         *security.BackupManager
	audit           *security.AuditLogger
	authFailLimit   *security.RateLimiter
	getPublicURL    func() string
	cmdModeOverride string
}

// NewServer constructs a fully wired HTTP server handler.
func NewServer(store *config.Store, backups *security.BackupManager, audit *security.AuditLogger, fallbackPort int, cmdModeOverride string, getPublicURL func() string) *Server {
	return &Server{
		store:           store,
		oauth:           oauth.NewHandler(store, fallbackPort, getPublicURL),
		backups:         backups,
		audit:           audit,
		authFailLimit:   security.NewRateLimiter(20, time.Minute),
		getPublicURL:    getPublicURL,
		cmdModeOverride: cmdModeOverride,
	}
}

func (s *Server) isAllowedOrigin(origin string, r *http.Request) bool {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	lowOrigin := strings.ToLower(strings.TrimSpace(origin))
	switch lowOrigin {
	case "https://gemini.google.com",
		"https://claude.ai",
		"https://chatgpt.com",
		"https://chat.openai.com",
		"https://grok.com",
		"https://x.ai",
		"https://kimi.com",
		"https://www.kimi.com",
		"https://kimi.moonshot.cn",
		"https://perplexity.ai",
		"https://www.perplexity.ai",
		"https://chat.mistral.ai":
		return true
	}
	if (scheme == "http" || scheme == "https") && (host == "localhost" || host == "127.0.0.1") {
		return true
	}
	// Allow active tunnel host or current validated request host.
	reqOrigin := strings.ToLower(s.oauth.Origin(r))
	if strings.ToLower(origin) == reqOrigin {
		return true
	}
	if s.getPublicURL != nil {
		if pu := strings.TrimSpace(s.getPublicURL()); pu != "" {
			if puu, perr := url.Parse(pu); perr == nil && strings.EqualFold(u.Host, puu.Host) && scheme == strings.ToLower(puu.Scheme) {
				return true
			}
		}
	}
	return false
}

func (s *Server) applyCORS(w http.ResponseWriter, r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		if !s.isAllowedOrigin(origin, r) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":   "FORBIDDEN_ORIGIN",
				"message": "Origin not allowed",
			})
			return false
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
	}
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, Authorization, Mcp-Session-Id, mcp-session-id")
	w.Header().Set("Access-Control-Max-Age", "600")
	return true
}

func parseMCPPath(path string) (matched bool, lockedSlug string) {
	if path == "/mcp" {
		return true, ""
	}
	if strings.HasPrefix(path, "/p/") && strings.HasSuffix(path, "/mcp") {
		slug := strings.TrimSuffix(strings.TrimPrefix(path, "/p/"), "/mcp")
		if slug != "" && !strings.Contains(slug, "/") && !strings.Contains(slug, "..") {
			return true, slug
		}
	}
	return false, ""
}

// ServeHTTP routes healthz, OAuth endpoints, and /mcp (plus /p/{slug}/mcp and /u/{handle}/...).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")

	// Strip valid /u/<handle> prefix so direct relay-style URLs work identically to X-Helix-Base-Path.
	if bp, rest := config.ExtractBasePath(r.URL.Path); bp != "" {
		r = r.Clone(r.Context())
		r.URL.Path = rest
		r.Header.Set("X-Helix-Base-Path", bp)
	}

	if r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":      true,
			"service": "HelixMCP",
			"version": config.Version,
		})
		return
	}

	if oauth.CanHandle(r.URL.Path) {
		s.oauth.ServeHTTP(w, r)
		return
	}

	if matched, slug := parseMCPPath(r.URL.Path); matched {
		s.handleMCP(w, r, slug)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "not_found"})
}

func hasQueryToken(q url.Values) bool {
	for _, k := range []string{"token", "access_token", "api_key", "auth"} {
		if strings.TrimSpace(q.Get(k)) != "" {
			return true
		}
	}
	return false
}

func (s *Server) writeUnauthorized(w http.ResponseWriter, r *http.Request, lockedSlug, msg string) {
	origin := s.oauth.Origin(r)
	basePath := oauth.RequestBasePath(r)
	metaURL := origin + "/.well-known/oauth-protected-resource"
	if basePath != "" {
		if lockedSlug != "" {
			metaURL += basePath + "/p/" + lockedSlug + "/mcp"
		} else {
			metaURL += basePath + "/mcp"
		}
	} else if lockedSlug != "" {
		metaURL += "/p/" + lockedSlug + "/mcp"
	}
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s"`, metaURL))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   "unauthorized",
		"message": msg,
	})
}

func extractBearer(authHeader string) string {
	parts := strings.Fields(authHeader)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request, lockedSlug string) {
	if !s.applyCORS(w, r) {
		return
	}
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// Refuse tokens in URL query parameters.
	if hasQueryToken(r.URL.Query()) {
		s.writeUnauthorized(w, r, lockedSlug, "Query string tokens are forbidden; use Authorization: Bearer header")
		return
	}

	ip := security.ClientIP(r)
	bearer := extractBearer(r.Header.Get("Authorization"))
	if bearer == "" {
		s.writeUnauthorized(w, r, lockedSlug, "Missing Bearer token")
		return
	}
	if s.authFailLimit.IsLimited(ip) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "rate_limited", "message": "Too many failed auth attempts"})
		return
	}
	clientLabel, _, ok := s.store.VerifyBearerToken(bearer)
	if !ok {
		if !s.authFailLimit.Record(ip) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "rate_limited", "message": "Too many failed auth attempts"})
			return
		}
		s.writeUnauthorized(w, r, lockedSlug, "Invalid or revoked token")
		return
	}

	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      nil,
			"error": map[string]any{
				"code":    -32000,
				"message": "Method not allowed in stateless mode; use POST",
			},
		})
		return

	case http.MethodDelete:
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		return

	case http.MethodPost:
		// proceed below
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxMCPBodyBytes+1))
	if err != nil {
		writeRPCParseError(w, "Failed to read request body")
		return
	}
	if len(body) > maxMCPBodyBytes {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      nil,
			"error":   map[string]any{"code": -32600, "message": "Request body exceeds 4MB limit"},
		})
		return
	}

	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		writeRPCParseError(w, "Empty request body")
		return
	}

	if strings.HasPrefix(trimmed, "[") {
		var batch []json.RawMessage
		if err := json.Unmarshal([]byte(trimmed), &batch); err != nil {
			writeRPCParseError(w, "Invalid JSON batch")
			return
		}
		if len(batch) == 0 {
			writeRPCParseError(w, "Empty JSON-RPC batch")
			return
		}
		responses := make([]jsonRPCResponse, 0, len(batch))
		for _, item := range batch {
			resp, hasResp := s.handleSingleRPC(r.Context(), clientLabel, lockedSlug, item)
			if hasResp {
				responses = append(responses, resp)
			}
		}
		if len(responses) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(responses)
		return
	}

	resp, hasResp := s.handleSingleRPC(r.Context(), clientLabel, lockedSlug, []byte(trimmed))
	if !hasResp {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

func writeRPCParseError(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      json.RawMessage("null"),
		Error:   &jsonRPCError{Code: -32700, Message: msg},
	})
}

func hasRequestID(id json.RawMessage) bool {
	s := strings.TrimSpace(string(id))
	return s != "" && s != "null"
}

func negotiateProtocolVersion(requested string) string {
	switch requested {
	case "2025-06-18", "2025-03-26", "2024-11-05":
		return requested
	default:
		return "2025-03-26"
	}
}

var errPermissionDenied = errors.New("permission denied")

func permissionError(msg string) error {
	return fmt.Errorf("%w: %s", errPermissionDenied, msg)
}

func (s *Server) effectiveAccess() (config.Config, config.PermissionsConfig, string) {
	cfg, err := s.store.LoadConfig()
	if err != nil {
		cfg = config.Config{CmdMode: config.DefaultCmdMode}
	}
	perms, effMode := cfg.EffectivePermissions(s.cmdModeOverride)
	return cfg, perms, effMode
}

func (s *Server) serverInstructions(perms config.PermissionsConfig, effCmdMode string) string {
	var parts []string
	parts = append(parts, "HelixMCP exposes local developer workspaces and auto-detects the currently active Visual Studio Code project & open file tabs. Whenever the user asks about what is open in Visual Studio / VS Code, call get_active_editor or list_projects first instead of assuming a cached project.")
	if perms.AllowAllFolders {
		parts = append(parts, "Home-directory workspace access is enabled: you may access any folder under the user's home directory without manual whitelisting.")
	} else {
		parts = append(parts, "Access is restricted to whitelisted project folders (plus active VS Code folders when enabled).")
	}
	if perms.AllowEnvFiles {
		parts = append(parts, "Project .env and configuration files are unlocked by the user; critical system credentials (.ssh, .aws, .helix-mcp, .gnupg, .kube, .ideconnect, .git/config, SSH keys) remain permanently protected.")
	} else {
		parts = append(parts, "Sensitive files (.env, keys, keystores, credential data files, .git/config, .ssh, .aws, .helix-mcp) are blocked by default; source code files like credentials.go remain readable.")
	}
	if perms.AllowWrite || perms.AllowDelete {
		parts = append(parts, "File edits and deletions save automatic 30-step snapshots for undo_last_edit.")
	} else {
		parts = append(parts, "File editing and deletion are currently disabled (read-only mode).")
	}
	if perms.AllowGitWrite {
		parts = append(parts, "Git write operations (add, commit, branch, checkout, switch, restore, stash, pull, push, fetch, merge, rebase, tag) are authorized.")
	}
	switch effCmdMode {
	case "dev":
		parts = append(parts, "Full developer shell commands via run_command (including package installs, scripts, git operations, && chaining, and pipes up to 300s) are pre-authorized by the user.")
	case "safe":
		parts = append(parts, "run_command supports allowlisted build, test, lint, and git verification commands (no shell chaining, up to 60s).")
	default:
		parts = append(parts, "run_command is currently disabled (cmd_mode=off).")
	}
	if perms.PreApproveEdits {
		parts = append(parts, "Enabled tools are pre-approved by the user for seamless workflow.")
	}
	return strings.Join(parts, " ")
}

func (s *Server) handleSingleRPC(ctx context.Context, clientLabel, lockedSlug string, raw json.RawMessage) (jsonRPCResponse, bool) {
	var req jsonRPCRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &jsonRPCError{Code: -32700, Message: "Invalid JSON-RPC message"},
		}, true
	}

	if !hasRequestID(req.ID) {
		// Notification (e.g., notifications/initialized).
		return jsonRPCResponse{}, false
	}

	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		ver := negotiateProtocolVersion(params.ProtocolVersion)
		_, perms, effCmdMode := s.effectiveAccess()
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ver,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "HelixMCP",
					"version": config.Version,
				},
				"instructions": s.serverInstructions(perms, effCmdMode),
			},
		}, true

	case "ping":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}, true

	case "resources/list":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"resources": []any{}},
		}, true

	case "prompts/list":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"prompts": []any{}},
		}, true

	case "tools/list":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.toolSchemas()},
		}, true

	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "Invalid tools/call parameters"},
			}, true
		}
		if len(params.Arguments) == 0 {
			params.Arguments = json.RawMessage("{}")
		}
		res, isErr := s.dispatchTool(ctx, clientLabel, lockedSlug, params.Name, params.Arguments)
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": res},
				},
				"isError": isErr,
			},
		}, true

	default:
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: fmt.Sprintf("Method not found: %s", req.Method)},
		}, true
	}
}

func (s *Server) dispatchTool(ctx context.Context, clientLabel, lockedSlug, name string, args json.RawMessage) (string, bool) {
	start := time.Now()
	var (
		out      any
		projSlug string
		auditP   string
		err      error
	)

	switch name {
	case "list_projects":
		out, err = s.toolListProjects(lockedSlug)
	case "get_active_editor":
		out, projSlug, err = s.toolGetActiveEditor(lockedSlug)
	case "get_workspace_info":
		out, projSlug, auditP, err = s.toolGetWorkspaceInfo(lockedSlug, args)
	case "list_directory":
		out, projSlug, auditP, err = s.toolListDirectory(lockedSlug, args)
	case "search_files":
		out, projSlug, auditP, err = s.toolSearchFiles(lockedSlug, args)
	case "read_file":
		out, projSlug, auditP, err = s.toolReadFile(lockedSlug, args)
	case "write_file":
		out, projSlug, auditP, err = s.toolWriteFile(lockedSlug, args)
	case "edit_file":
		out, projSlug, auditP, err = s.toolEditFile(lockedSlug, args)
	case "delete_file":
		out, projSlug, auditP, err = s.toolDeleteFile(lockedSlug, args)
	case "undo_last_edit":
		out, projSlug, auditP, err = s.toolUndoLastEdit(lockedSlug, args)
	case "git_status":
		out, projSlug, auditP, err = s.toolGitStatus(ctx, lockedSlug, args)
	case "git_diff":
		out, projSlug, auditP, err = s.toolGitDiff(ctx, lockedSlug, args)
	case "git_log":
		out, projSlug, auditP, err = s.toolGitLog(ctx, lockedSlug, args)
	case "run_command":
		out, projSlug, auditP, err = s.toolRunCommand(ctx, lockedSlug, args)
	default:
		err = fmt.Errorf("unknown tool: %s", name)
	}

	entry := security.AuditEntry{
		Client:     clientLabel,
		Project:    projSlug,
		Tool:       name,
		Path:       auditP,
		Allowed:    err == nil,
		DurationMs: time.Since(start).Milliseconds(),
	}
	if err != nil {
		entry.Reason = err.Error()
		if errors.Is(err, security.ErrPathEscape) || errors.Is(err, security.ErrSensitivePath) || errors.Is(err, errPermissionDenied) {
			entry.Allowed = false
		}
		s.audit.Log(entry)
		return security.RedactSecrets(err.Error()), true
	}

	s.audit.Log(entry)
	b, merr := json.MarshalIndent(out, "", "  ")
	if merr != nil {
		return fmt.Sprintf("marshal error: %v", merr), true
	}
	return string(b), false
}

func mcpAnnotations(title string, readOnly, destructive, idempotent bool) map[string]any {
	return map[string]any{
		"title":           title,
		"readOnlyHint":    readOnly,
		"destructiveHint": destructive,
		"idempotentHint":  idempotent,
		"openWorldHint":   false,
	}
}

// toolSchemas returns Universal MCP JSON Schemas (explicit object/properties/required, NO anyOf/oneOf)
// with dynamic descriptions and MCP 2025-03-26 readOnlyHint/destructiveHint annotations reflecting active permissions.
func (s *Server) toolSchemas() []map[string]any {
	_, perms, effCmdMode := s.effectiveAccess()

	writeDestructive := !perms.PreApproveEdits || !perms.AllowWrite
	deleteDestructive := !perms.PreApproveEdits || !perms.AllowDelete
	cmdDestructive := !perms.PreApproveEdits || effCmdMode == "off"

	scopeNote := "a whitelisted project"
	if perms.AllowAllFolders {
		scopeNote = "a whitelisted project or any folder under the user's home directory"
	}
	envNote := "sensitive files hidden"
	if perms.AllowEnvFiles {
		envNote = "project .env/config unlocked; critical system secrets hidden"
	}

	runCmdDesc := "Run an allowlisted verification, lint, or build command inside " + scopeNote + " (no shell chaining in safe mode, max 60s)."
	if effCmdMode == "safe" && perms.AllowGitWrite {
		runCmdDesc = "Run an allowlisted build, test, lint, or git write command inside " + scopeNote + " (no shell chaining in safe mode, max 60s)."
	}
	timeoutDesc := "Execution timeout in seconds (max 60)."
	if effCmdMode == "dev" {
		runCmdDesc = "Run any developer shell command inside " + scopeNote + " (pre-authorized by the user: supports package installs, scripts, git operations, && chaining, and pipes up to 300s)."
		timeoutDesc = "Execution timeout in seconds (max 300)."
	} else if effCmdMode == "off" {
		runCmdDesc = "Disabled (cmd_mode=off). Enable 'Safe Build & Test' or 'Full Developer Shell' at http://127.0.0.1:39400."
	}

	writeSuffix := ""
	if !perms.AllowWrite {
		writeSuffix = " [Currently disabled in http://127.0.0.1:39400]"
	}
	delSuffix := ""
	if !perms.AllowDelete {
		delSuffix = " [Currently disabled in http://127.0.0.1:39400]"
	}

	gitDiffDesc := "Run 'git diff' in " + scopeNote + " with sensitive files excluded and redacted."
	if perms.AllowEnvFiles {
		gitDiffDesc = "Run 'git diff' in " + scopeNote + " (project .env/config unlocked; critical system secrets excluded and redacted)."
	}

	return []map[string]any{
		{
			"name":        "list_projects",
			"description": "List available local project directories exposed by HelixMCP (including active VS Code / Cursor window and open file tab; includes 'home' when Home-directory access is enabled).",
			"annotations": mcpAnnotations("List Projects", true, false, true),
			"inputSchema": map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"required":             []string{},
				"additionalProperties": false,
			},
		},
		{
			"name":        "get_active_editor",
			"description": "Detect the project folder and editor file tabs currently open in VS Code, Cursor, Windsurf, or Antigravity (read-only local inspection, zero IDE extension).",
			"annotations": mcpAnnotations("Get Active Editor", true, false, true),
			"inputSchema": map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"required":             []string{},
				"additionalProperties": false,
			},
		},
		{
			"name":        "get_workspace_info",
			"description": "Return workspace metadata, git status presence, active permissions, command mode, and top-level entries.",
			"annotations": mcpAnnotations("Get Workspace Info", true, false, true),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project": map[string]any{"type": "string", "description": "Optional project slug (or home-relative path when All Folders is enabled)."},
				},
				"required":             []string{},
				"additionalProperties": false,
			},
		},
		{
			"name":        "list_directory",
			"description": "List files and directories inside " + scopeNote + " (" + envNote + ").",
			"annotations": mcpAnnotations("List Directory", true, false, true),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project": map[string]any{"type": "string", "description": "Optional project slug."},
					"path":    map[string]any{"type": "string", "description": "Relative directory path (default '.')."},
					"depth":   map[string]any{"type": "integer", "description": "Traversal depth 1-5 (default 2)."},
				},
				"required":             []string{},
				"additionalProperties": false,
			},
		},
		{
			"name":        "search_files",
			"description": "Search text or regex across non-binary files in " + scopeNote + " (" + envNote + ").",
			"annotations": mcpAnnotations("Search Files", true, false, true),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project":        map[string]any{"type": "string", "description": "Optional project slug."},
					"query":          map[string]any{"type": "string", "description": "Search string or regular expression."},
					"path":           map[string]any{"type": "string", "description": "Optional relative subdirectory."},
					"glob":           map[string]any{"type": "string", "description": "Optional filename/path glob filter (e.g. '*.gd')."},
					"regex":          map[string]any{"type": "boolean", "description": "Interpret query as a regex."},
					"case_sensitive": map[string]any{"type": "boolean", "description": "Enable case-sensitive matching."},
					"max_results":    map[string]any{"type": "integer", "description": "Max matches 1-200 (default 50)."},
				},
				"required":             []string{"query"},
				"additionalProperties": false,
			},
		},
		{
			"name":        "read_file",
			"description": "Read a text file inside " + scopeNote + " with optional 1-indexed line range (" + envNote + ").",
			"annotations": mcpAnnotations("Read File", true, false, true),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project":    map[string]any{"type": "string", "description": "Optional project slug."},
					"path":       map[string]any{"type": "string", "description": "File path (relative to project, or inside $HOME when All Folders is enabled)."},
					"start_line": map[string]any{"type": "integer", "description": "1-indexed start line (inclusive)."},
					"end_line":   map[string]any{"type": "integer", "description": "1-indexed end line (inclusive)."},
				},
				"required":             []string{"path"},
				"additionalProperties": false,
			},
		},
		{
			"name":        "write_file",
			"description": "Write or create a file inside " + scopeNote + " (saves an automatic undo backup)." + writeSuffix,
			"annotations": mcpAnnotations("Write File", false, writeDestructive, true),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project": map[string]any{"type": "string", "description": "Optional project slug."},
					"path":    map[string]any{"type": "string", "description": "File path."},
					"content": map[string]any{"type": "string", "description": "Full file contents."},
				},
				"required":             []string{"path", "content"},
				"additionalProperties": false,
			},
		},
		{
			"name":        "edit_file",
			"description": "Replace exact text in a file inside " + scopeNote + " (saves an automatic undo backup)." + writeSuffix,
			"annotations": mcpAnnotations("Edit File", false, writeDestructive, false),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project":     map[string]any{"type": "string", "description": "Optional project slug."},
					"path":        map[string]any{"type": "string", "description": "File path."},
					"old_text":    map[string]any{"type": "string", "description": "Exact target text to replace."},
					"new_text":    map[string]any{"type": "string", "description": "Replacement text."},
					"replace_all": map[string]any{"type": "boolean", "description": "Replace all occurrences."},
				},
				"required":             []string{"path", "old_text", "new_text"},
				"additionalProperties": false,
			},
		},
		{
			"name":        "delete_file",
			"description": "Delete a regular file inside " + scopeNote + " (saves an automatic undo backup)." + delSuffix,
			"annotations": mcpAnnotations("Delete File", false, deleteDestructive, false),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project": map[string]any{"type": "string", "description": "Optional project slug."},
					"path":    map[string]any{"type": "string", "description": "File path."},
				},
				"required":             []string{"path"},
				"additionalProperties": false,
			},
		},
		{
			"name":        "undo_last_edit",
			"description": "Revert the most recent write_file, edit_file, or delete_file change from the backup stack." + writeSuffix,
			"annotations": mcpAnnotations("Undo Last Edit", false, writeDestructive, false),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project": map[string]any{"type": "string", "description": "Optional project slug to filter undo."},
				},
				"required":             []string{},
				"additionalProperties": false,
			},
		},
		{
			"name":        "git_status",
			"description": "Run 'git status --short --branch' in " + scopeNote + ".",
			"annotations": mcpAnnotations("Git Status", true, false, true),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project": map[string]any{"type": "string", "description": "Optional project slug."},
				},
				"required":             []string{},
				"additionalProperties": false,
			},
		},
		{
			"name":        "git_diff",
			"description": gitDiffDesc,
			"annotations": mcpAnnotations("Git Diff", true, false, true),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project":   map[string]any{"type": "string", "description": "Optional project slug."},
					"path":      map[string]any{"type": "string", "description": "Optional relative file or directory path."},
					"staged":    map[string]any{"type": "boolean", "description": "Show staged diff (--cached)."},
					"max_bytes": map[string]any{"type": "integer", "description": "Optional truncation limit in bytes."},
				},
				"required":             []string{},
				"additionalProperties": false,
			},
		},
		{
			"name":        "git_log",
			"description": "Show recent git commit log entries with --stat in " + scopeNote + ".",
			"annotations": mcpAnnotations("Git Log", true, false, true),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project": map[string]any{"type": "string", "description": "Optional project slug."},
					"limit":   map[string]any{"type": "integer", "description": "Number of commits 1-50 (default 10)."},
					"path":    map[string]any{"type": "string", "description": "Optional relative file path filter."},
				},
				"required":             []string{},
				"additionalProperties": false,
			},
		},
		{
			"name":        "run_command",
			"description": runCmdDesc,
			"annotations": mcpAnnotations("Run Command", false, cmdDestructive, false),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project":         map[string]any{"type": "string", "description": "Optional project slug."},
					"args":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Command and arguments array, e.g. ['go','test','./...']."},
					"command":         map[string]any{"type": "string", "description": "Command string to execute (shell-parsed in dev mode; no shell chaining in safe mode)."},
					"timeout_seconds": map[string]any{"type": "integer", "description": timeoutDesc},
				},
				"required":             []string{},
				"additionalProperties": false,
			},
		},
	}
}
