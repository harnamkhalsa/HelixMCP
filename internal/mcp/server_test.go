package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"helixmcp/internal/config"
	"helixmcp/internal/security"
)

func setupTestServer(t *testing.T) (*config.Store, *Server, string, string) {
	t.Helper()
	stateDir := t.TempDir()
	projDir := t.TempDir()
	store, err := config.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	master, _, err := store.Init([]string{projDir})
	if err != nil {
		t.Fatal(err)
	}
	backups, err := security.NewBackupManager(store.BackupsDir(), 30)
	if err != nil {
		t.Fatal(err)
	}
	audit := security.NewAuditLogger(store.AuditPath())
	srv := NewServer(store, backups, audit, 39400, "", func() string { return "https://unit.trycloudflare.com" })
	return store, srv, projDir, master
}

func rpcCall(t *testing.T, srv *Server, path, token, origin string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	return rr
}

func TestEndToEndOAuthMCPToolsUndoAndRevoke(t *testing.T) {
	store, srv, projDir, master := setupTestServer(t)

	// Seed a git repo with a normal file and a tracked .env file to verify git_diff redaction/exclusion.
	if err := os.WriteFile(filepath.Join(projDir, "hello.txt"), []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, ".env"), []byte("SECRET_KEY=SUPER_SECRET_12345\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("git", "-C", projDir, "init").Run(); err == nil {
		_ = exec.Command("git", "-C", projDir, "config", "user.email", "t@example.com").Run()
		_ = exec.Command("git", "-C", projDir, "config", "user.name", "Test").Run()
		_ = exec.Command("git", "-C", projDir, "add", "hello.txt", ".env").Run()
		_ = exec.Command("git", "-C", projDir, "commit", "-m", "init").Run()
		_ = os.WriteFile(filepath.Join(projDir, ".env"), []byte("SECRET_KEY=LEAKED_VALUE_999\n"), 0o600)
		_ = os.WriteFile(filepath.Join(projDir, "hello.txt"), []byte("hello modified\n"), 0o644)
	}

	// 1. Register + Authorize + Token (full OAuth 2.1 PKCE S256 flow).
	regBody, _ := json.Marshal(map[string]any{
		"client_name":                "Gemini DevMode",
		"redirect_uris":              []string{"https://gemini.google.com/cb"},
		"token_endpoint_auth_method": "none",
	})
	regRR := httptest.NewRecorder()
	srv.ServeHTTP(regRR, httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader(regBody)))
	if regRR.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", regRR.Code, regRR.Body.String())
	}
	var reg struct {
		ClientID string `json:"client_id"`
	}
	_ = json.Unmarshal(regRR.Body.Bytes(), &reg)

	verifier := "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	form := url.Values{
		"client_id":             {reg.ClientID},
		"redirect_uri":          {"https://gemini.google.com/cb"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"master_token":          {master},
		"action":                {"approve"},
	}
	authReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	authReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	authRR := httptest.NewRecorder()
	srv.ServeHTTP(authRR, authReq)
	if authRR.Code != http.StatusFound {
		t.Fatalf("authorize: %d %s", authRR.Code, authRR.Body.String())
	}
	loc, _ := url.Parse(authRR.Header().Get("Location"))
	code := loc.Query().Get("code")

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {reg.ClientID},
		"code":          {code},
		"redirect_uri":  {"https://gemini.google.com/cb"},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRR := httptest.NewRecorder()
	srv.ServeHTTP(tokRR, tokReq)
	if tokRR.Code != http.StatusOK {
		t.Fatalf("token: %d %s", tokRR.Code, tokRR.Body.String())
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(tokRR.Body.Bytes(), &tokResp)
	token := tokResp.AccessToken
	if !strings.HasPrefix(token, "hxo_") {
		t.Fatalf("expected hxo_ token, got %q", token)
	}

	// 2. Origin firewall, query-token ban, stateless GET/DELETE/OPTIONS.
	evilRR := rpcCall(t, srv, "/mcp", token, "https://evil.example.com", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	if evilRR.Code != http.StatusForbidden || !strings.Contains(evilRR.Body.String(), "FORBIDDEN_ORIGIN") {
		t.Fatalf("expected 403 FORBIDDEN_ORIGIN, got %d %s", evilRR.Code, evilRR.Body.String())
	}
	qTokReq := httptest.NewRequest(http.MethodPost, "/mcp?token="+token, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	qTokRR := httptest.NewRecorder()
	srv.ServeHTTP(qTokRR, qTokReq)
	if qTokRR.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for query string token, got %d", qTokRR.Code)
	}
	getReq := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	getReq.Header.Set("Authorization", "Bearer "+token)
	getRR := httptest.NewRecorder()
	srv.ServeHTTP(getRR, getReq)
	if getRR.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /mcp, got %d", getRR.Code)
	}
	delReq := httptest.NewRequest(http.MethodDelete, "/mcp", nil)
	delReq.Header.Set("Authorization", "Bearer "+token)
	delRR := httptest.NewRecorder()
	srv.ServeHTTP(delRR, delReq)
	if delRR.Code != http.StatusOK {
		t.Fatalf("expected 200 for DELETE /mcp, got %d", delRR.Code)
	}
	optReq := httptest.NewRequest(http.MethodOptions, "/mcp", nil)
	optReq.Header.Set("Origin", "https://gemini.google.com")
	optRR := httptest.NewRecorder()
	srv.ServeHTTP(optRR, optReq)
	if optRR.Code != http.StatusNoContent || optRR.Header().Get("Access-Control-Allow-Origin") != "https://gemini.google.com" {
		t.Fatalf("OPTIONS failed: %d headers=%v", optRR.Code, optRR.Header())
	}

	// 3. initialize (allowed origin gemini.google.com).
	initRR := rpcCall(t, srv, "/mcp", token, "https://gemini.google.com", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": "2025-06-18"},
	})
	if initRR.Code != http.StatusOK || !strings.Contains(initRR.Body.String(), `"2025-06-18"`) {
		t.Fatalf("initialize failed: %d %s", initRR.Code, initRR.Body.String())
	}

	// 4. notifications/initialized -> 202 empty body.
	notifRR := rpcCall(t, srv, "/mcp", token, "", map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	if notifRR.Code != http.StatusAccepted || notifRR.Body.Len() != 0 {
		t.Fatalf("notification expected 202 empty, got %d %q", notifRR.Code, notifRR.Body.String())
	}

	// 5. tools/list -> 13 tools, no anyOf/oneOf.
	listRR := rpcCall(t, srv, "/mcp", token, "", map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	if listRR.Code != http.StatusOK {
		t.Fatalf("tools/list: %d %s", listRR.Code, listRR.Body.String())
	}
	listStr := listRR.Body.String()
	if strings.Contains(listStr, `"anyOf"`) || strings.Contains(listStr, `"oneOf"`) {
		t.Fatalf("tool schemas must not contain anyOf/oneOf")
	}
	var listResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listRR.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Result.Tools) != 14 {
		t.Fatalf("expected 14 tools, got %d", len(listResp.Result.Tools))
	}

	// 6. write_file -> edit_file -> delete_file -> undo_last_edit x3.
	callTool := func(id int, name string, args map[string]any) (string, bool) {
		rr := rpcCall(t, srv, "/mcp", token, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  "tools/call",
			"params":  map[string]any{"name": name, "arguments": args},
		})
		if rr.Code != http.StatusOK {
			t.Fatalf("tool %s HTTP %d: %s", name, rr.Code, rr.Body.String())
		}
		var resp struct {
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp.Result.Content[0].Text, resp.Result.IsError
	}

	if txt, isErr := callTool(10, "write_file", map[string]any{"path": "demo.txt", "content": "alpha"}); isErr {
		t.Fatalf("write_file failed: %s", txt)
	}
	if txt, isErr := callTool(11, "edit_file", map[string]any{"path": "demo.txt", "old_text": "alpha", "new_text": "beta"}); isErr {
		t.Fatalf("edit_file failed: %s", txt)
	}
	if txt, isErr := callTool(12, "delete_file", map[string]any{"path": "demo.txt"}); isErr {
		t.Fatalf("delete_file failed: %s", txt)
	}
	// Undo delete -> beta
	if txt, isErr := callTool(13, "undo_last_edit", map[string]any{}); isErr {
		t.Fatalf("undo 1 failed: %s", txt)
	}
	b, _ := os.ReadFile(filepath.Join(projDir, "demo.txt"))
	if string(b) != "beta" {
		t.Fatalf("after undo 1 got %q, want beta", b)
	}
	// Undo edit -> alpha
	if txt, isErr := callTool(14, "undo_last_edit", map[string]any{}); isErr {
		t.Fatalf("undo 2 failed: %s", txt)
	}
	b, _ = os.ReadFile(filepath.Join(projDir, "demo.txt"))
	if string(b) != "alpha" {
		t.Fatalf("after undo 2 got %q, want alpha", b)
	}
	// Undo write -> deleted
	if txt, isErr := callTool(15, "undo_last_edit", map[string]any{}); isErr {
		t.Fatalf("undo 3 failed: %s", txt)
	}
	if _, err := os.Stat(filepath.Join(projDir, "demo.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected demo.txt removed after undo 3")
	}

	// 7. Secret blocks on read_file & git_diff.
	if _, isErr := callTool(16, "read_file", map[string]any{"path": ".env"}); !isErr {
		t.Fatalf("expected read_file .env to be blocked")
	}
	if diffTxt, isErr := callTool(17, "git_diff", map[string]any{}); isErr {
		t.Fatalf("git_diff failed: %s", diffTxt)
	} else if strings.Contains(diffTxt, "LEAKED_VALUE_999") || strings.Contains(diffTxt, "SUPER_SECRET_12345") {
		t.Fatalf("git_diff leaked .env contents: %s", diffTxt)
	} else if !strings.Contains(diffTxt, "hello modified") {
		t.Fatalf("expected hello.txt diff present: %s", diffTxt)
	}

	// 8. run_command safe allowlist.
	if out, isErr := callTool(18, "run_command", map[string]any{"args": []string{"go", "version"}}); isErr || !strings.Contains(out, "go1.") {
		t.Fatalf("expected go version allowed, got isErr=%v out=%s", isErr, out)
	}
	for _, badCmd := range []map[string]any{
		{"command": "go version; id"},
		{"args": []string{"rm", "-rf", "/"}},
		{"args": []string{"git", "show", "HEAD:.env"}},
		{"args": []string{"git", "diff", "--no-index", "/etc/passwd", "/dev/null"}},
	} {
		if _, isErr := callTool(19, "run_command", badCmd); !isErr {
			t.Fatalf("expected run_command blocked for %v", badCmd)
		}
	}

	// 9. Project-locked endpoint rejects wrong project slug.
	cfg, _ := store.LoadConfig()
	slug := cfg.AllowedProjects[0].Slug
	lockRR := rpcCall(t, srv, "/p/"+slug+"/mcp", token, "", map[string]any{
		"jsonrpc": "2.0",
		"id":      20,
		"method":  "tools/call",
		"params":  map[string]any{"name": "get_workspace_info", "arguments": map[string]any{"project": "other-proj"}},
	})
	if !strings.Contains(lockRR.Body.String(), `"isError":true`) {
		t.Fatalf("expected locked endpoint to reject other project: %s", lockRR.Body.String())
	}

	// 10. Audit log written without secrets.
	auditBytes, err := os.ReadFile(store.AuditPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(auditBytes), token) || strings.Contains(string(auditBytes), master) || strings.Contains(string(auditBytes), "alpha") {
		t.Fatalf("audit log leaked sensitive content/token!")
	}

	// 11. Revoke all -> subsequent POST /mcp returns 401 with WWW-Authenticate!
	if _, err := store.RevokeAllGrants(); err != nil {
		t.Fatal(err)
	}
	revRR := rpcCall(t, srv, "/mcp", token, "", map[string]any{"jsonrpc": "2.0", "id": 99, "method": "ping"})
	if revRR.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revoke-all, got %d %s", revRR.Code, revRR.Body.String())
	}
	if ww := revRR.Header().Get("WWW-Authenticate"); !strings.Contains(ww, "resource_metadata=") {
		t.Fatalf("missing WWW-Authenticate resource_metadata header: %q", ww)
	}
}

func TestPermissionsPresetsGatesAndDynamicSchemas(t *testing.T) {
	// 1. Config preset helpers and backward-compatible EffectivePermissions.
	ro, roMode, err := config.PresetPermissions("readonly")
	if err != nil || roMode != "off" || ro.Preset != "readonly" || ro.AllowWrite || !ro.AllowRead {
		t.Fatalf("unexpected readonly preset: %+v mode=%s err=%v", ro, roMode, err)
	}
	bal, balMode, err := config.PresetPermissions("balanced")
	if err != nil || balMode != "safe" || bal.Preset != "balanced" || !bal.AllowWrite || bal.AllowGitWrite {
		t.Fatalf("unexpected balanced preset: %+v mode=%s err=%v", bal, balMode, err)
	}
	full, fullMode, err := config.PresetPermissions("full")
	if err != nil || fullMode != "dev" || full.Preset != "full" || !full.AllowGitWrite || !full.AllowEnvFiles || !full.AllowAllFolders {
		t.Fatalf("unexpected full preset: %+v mode=%s err=%v", full, fullMode, err)
	}
	if _, _, err := config.PresetPermissions("unknown"); err == nil {
		t.Fatalf("expected error for unknown preset")
	}
	devDef := config.DefaultPermissions("dev")
	if devDef.Preset != "custom" || !devDef.AllowWrite || devDef.AllowGitWrite {
		t.Fatalf("unexpected DefaultPermissions(dev): %+v", devDef)
	}
	var legacy config.Config
	legacy.CmdMode = "safe"
	lp, lm := legacy.EffectivePermissions("")
	if lp.Preset != "balanced" || lm != "safe" {
		t.Fatalf("expected legacy config -> balanced/safe, got %+v %s", lp, lm)
	}
	op, om := legacy.EffectivePermissions("dev")
	if op.Preset != "custom" || om != "dev" {
		t.Fatalf("expected cmdModeOverride dev -> custom/dev, got %+v %s", op, om)
	}

	// 2. Live MCP server with readonly, balanced, and full presets.
	store, srv, projDir, master := setupTestServer(t)
	if err := os.WriteFile(filepath.Join(projDir, ".env"), []byte("APP_MODE=dev\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "credentials.go"), []byte("package demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(projDir, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, ".ssh", "id_ed25519"), []byte("PRIVATE"), 0o600); err != nil {
		t.Fatal(err)
	}

	callTool := func(id int, name string, args map[string]any) (string, bool) {
		rr := rpcCall(t, srv, "/mcp", master, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  "tools/call",
			"params":  map[string]any{"name": name, "arguments": args},
		})
		if rr.Code != http.StatusOK {
			t.Fatalf("tool %s HTTP %d: %s", name, rr.Code, rr.Body.String())
		}
		var resp struct {
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp.Result.Content[0].Text, resp.Result.IsError
	}

	// Balanced default: credentials.go readable, .env blocked, write_file destructiveHint=false (pre_approve_edits=true).
	if txt, isErr := callTool(1, "read_file", map[string]any{"path": "credentials.go"}); isErr || !strings.Contains(txt, "package demo") {
		t.Fatalf("expected credentials.go readable in balanced mode, got isErr=%v txt=%s", isErr, txt)
	}
	if txt, isErr := callTool(2, "read_file", map[string]any{"path": ".env"}); !isErr || !strings.Contains(txt, "http://127.0.0.1:39400") {
		t.Fatalf("expected .env blocked with actionable message, got isErr=%v txt=%s", isErr, txt)
	}
	listRR := rpcCall(t, srv, "/mcp", master, "", map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
	var listDoc struct {
		Result struct {
			Tools []struct {
				Name        string         `json:"name"`
				Description string         `json:"description"`
				Annotations map[string]any `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
	}
	_ = json.Unmarshal(listRR.Body.Bytes(), &listDoc)
	findTool := func(name string) (string, bool) {
		for _, tl := range listDoc.Result.Tools {
			if tl.Name == name {
				dh, _ := tl.Annotations["destructiveHint"].(bool)
				return tl.Description, dh
			}
		}
		t.Fatalf("tool %s not found", name)
		return "", false
	}
	if _, dh := findTool("write_file"); dh {
		t.Fatalf("expected write_file destructiveHint=false when pre_approve_edits=true")
	}

	// Readonly preset blocks write_file, delete_file, and run_command and records Allowed=false in audit.jsonl.
	cfg, _ := store.LoadRawConfig()
	cfg.CmdMode = roMode
	cfg.Permissions = &ro
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if txt, isErr := callTool(4, "write_file", map[string]any{"path": "nope.txt", "content": "x"}); !isErr || !strings.Contains(txt, "http://127.0.0.1:39400") {
		t.Fatalf("expected write_file blocked in readonly, got isErr=%v txt=%s", isErr, txt)
	}
	if txt, isErr := callTool(5, "delete_file", map[string]any{"path": "credentials.go"}); !isErr || !strings.Contains(txt, "http://127.0.0.1:39400") {
		t.Fatalf("expected delete_file blocked in readonly, got isErr=%v txt=%s", isErr, txt)
	}
	if txt, isErr := callTool(6, "run_command", map[string]any{"args": []string{"go", "version"}}); !isErr || !strings.Contains(txt, "cmd_mode=off") {
		t.Fatalf("expected run_command blocked in readonly, got isErr=%v txt=%s", isErr, txt)
	}
	auditBytes, _ := os.ReadFile(store.AuditPath())
	if !strings.Contains(string(auditBytes), `"tool":"write_file"`) || !strings.Contains(string(auditBytes), `"allowed":false`) {
		t.Fatalf("expected denied write_file logged with allowed=false: %s", string(auditBytes))
	}

	// Full preset: unlocks .env, dev shell commands (&&), keeps .ssh permanently blocked, and updates initialize instructions + tool schemas!
	cfg.CmdMode = fullMode
	cfg.Permissions = &full
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	initRR := rpcCall(t, srv, "/mcp", master, "", map[string]any{
		"jsonrpc": "2.0",
		"id":      7,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": "2025-06-18"},
	})
	if !strings.Contains(initRR.Body.String(), "Full developer shell commands") || !strings.Contains(initRR.Body.String(), "300s") {
		t.Fatalf("expected full dev initialize instructions, got %s", initRR.Body.String())
	}
	listRR = rpcCall(t, srv, "/mcp", master, "", map[string]any{"jsonrpc": "2.0", "id": 8, "method": "tools/list"})
	_ = json.Unmarshal(listRR.Body.Bytes(), &listDoc)
	if desc, dh := findTool("run_command"); dh || !strings.Contains(desc, "300s") {
		t.Fatalf("expected run_command pre-approved with 300s in full mode, got dh=%v desc=%s", dh, desc)
	}
	if txt, isErr := callTool(9, "read_file", map[string]any{"path": ".env"}); isErr || !strings.Contains(txt, "APP_MODE=dev") {
		t.Fatalf("expected .env unlocked in full mode, got isErr=%v txt=%s", isErr, txt)
	}
	if _, isErr := callTool(10, "read_file", map[string]any{"path": ".ssh/id_ed25519"}); !isErr {
		t.Fatalf("expected .ssh/id_ed25519 permanently blocked even in full mode")
	}
	if txt, isErr := callTool(11, "run_command", map[string]any{"command": "echo first && echo second"}); isErr || !strings.Contains(txt, "second") {
		t.Fatalf("expected dev shell chaining allowed in full mode, got isErr=%v txt=%s", isErr, txt)
	}

	// PreApproveEdits=false restores destructiveHint=true on mutating tools.
	fullNoPre := full
	fullNoPre.PreApproveEdits = false
	cfg.Permissions = &fullNoPre
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	listRR = rpcCall(t, srv, "/mcp", master, "", map[string]any{"jsonrpc": "2.0", "id": 12, "method": "tools/list"})
	_ = json.Unmarshal(listRR.Body.Bytes(), &listDoc)
	if _, dh := findTool("edit_file"); !dh {
		t.Fatalf("expected edit_file destructiveHint=true when pre_approve_edits=false")
	}
}

func TestAllowAllFoldersAndHomeContainment(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	otherDir := filepath.Join(fakeHome, "side-project")
	if err := os.MkdirAll(otherDir, 0o755); err != nil {
		t.Fatal(err)
	}
	notePath := filepath.Join(otherDir, "notes.txt")
	if err := os.WriteFile(notePath, []byte("from-home"), 0o644); err != nil {
		t.Fatal(err)
	}
	sshDir := filepath.Join(fakeHome, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "id_rsa"), []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	store, srv, _, master := setupTestServer(t)
	full, fullMode, _ := config.PresetPermissions("full")
	cfg, _ := store.LoadRawConfig()
	cfg.CmdMode = fullMode
	cfg.Permissions = &full
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	callTool := func(id int, name string, args map[string]any) (string, bool) {
		rr := rpcCall(t, srv, "/mcp", master, "", map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  "tools/call",
			"params":  map[string]any{"name": name, "arguments": args},
		})
		var resp struct {
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		_ = json.Unmarshal(rr.Body.Bytes(), &resp)
		return resp.Result.Content[0].Text, resp.Result.IsError
	}

	if txt, isErr := callTool(1, "list_projects", map[string]any{}); isErr || !strings.Contains(txt, `"slug": "home"`) {
		t.Fatalf("expected virtual 'home' project in list_projects, got isErr=%v txt=%s", isErr, txt)
	}
	if txt, isErr := callTool(2, "read_file", map[string]any{"path": notePath}); isErr || !strings.Contains(txt, "from-home") {
		t.Fatalf("expected absolute path inside $HOME readable, got isErr=%v txt=%s", isErr, txt)
	}
	if txt, isErr := callTool(3, "read_file", map[string]any{"project": "~/side-project", "path": "notes.txt"}); isErr || !strings.Contains(txt, "from-home") {
		t.Fatalf("expected tilde project path readable, got isErr=%v txt=%s", isErr, txt)
	}
	// Write + Undo outside default project inside $HOME must work cleanly.
	if txt, isErr := callTool(4, "write_file", map[string]any{"path": notePath, "content": "updated-home"}); isErr {
		t.Fatalf("expected write_file inside $HOME ok, got %s", txt)
	}
	if txt, isErr := callTool(5, "undo_last_edit", map[string]any{"project": "home"}); isErr {
		t.Fatalf("expected undo_last_edit on home project ok, got %s", txt)
	}
	got, _ := os.ReadFile(notePath)
	if string(got) != "from-home" {
		t.Fatalf("after undo got %q, want from-home", string(got))
	}
	// Outside $HOME and ~/.ssh MUST remain blocked!
	if _, isErr := callTool(6, "read_file", map[string]any{"path": "/etc/passwd"}); !isErr {
		t.Fatalf("expected /etc/passwd blocked even with AllowAllFolders")
	}
	if _, isErr := callTool(7, "read_file", map[string]any{"path": filepath.Join(sshDir, "id_rsa")}); !isErr {
		t.Fatalf("expected ~/.ssh/id_rsa blocked even with AllowAllFolders")
	}
}

func TestSafeArgsAndDevShellBuilder(t *testing.T) {
	// Dev shell OS matrix.
	winPS := buildDevShellArgsForOS("windows", "echo hi", func(string) (string, error) { return `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, nil })
	if len(winPS) != 5 || winPS[0] != "powershell.exe" || winPS[3] != "-Command" {
		t.Fatalf("unexpected Windows PowerShell args: %v", winPS)
	}
	winCmd := buildDevShellArgsForOS("windows", "echo hi", func(string) (string, error) { return "", exec.ErrNotFound })
	if len(winCmd) != 3 || winCmd[0] != "cmd.exe" || winCmd[1] != "/C" {
		t.Fatalf("unexpected Windows cmd.exe fallback args: %v", winCmd)
	}
	unixSh := buildDevShellArgsForOS("linux", "echo hi", nil)
	if len(unixSh) != 3 || unixSh[0] != "sh" || unixSh[1] != "-c" {
		t.Fatalf("unexpected Unix shell args: %v", unixSh)
	}

	// Safe mode tool allowlist expansion.
	okSafe := [][]string{
		{"go", "list", "./..."},
		{"go", "mod", "tidy"},
		{"npm", "run", "dev"},
		{"pnpm", "lint"},
		{"yarn", "check"},
		{"bun", "test"},
		{"npx", "tsc", "--noEmit"},
		{"npx", "--no-install", "eslint", "."},
		{"pytest", "-q"},
		{"python", "-m", "ruff", "check"},
		{"python3", "-m", "mypy", "."},
		{"php", "-l", "index.php"},
		{"php", "artisan", "test"},
		{"composer", "validate"},
		{"dotnet", "test"},
		{"cargo", "clippy"},
		{"flutter", "build", "apk"},
		{"dart", "pub", "get"},
		{"make", "test"},
	}
	for _, cmd := range okSafe {
		if err := validateSafeArgs(cmd, false, false); err != nil {
			t.Errorf("expected safe cmd allowed %v, got %v", cmd, err)
		}
	}

	// Git write gating + dangerous flags still blocked.
	if err := validateSafeArgs([]string{"git", "commit", "-m", "fix credentials"}, false, false); err == nil {
		t.Fatalf("expected git commit blocked when allowGitWrite=false")
	}
	if err := validateSafeArgs([]string{"git", "commit", "-m", "fix credentials"}, false, true); err != nil {
		t.Fatalf("expected git commit allowed when allowGitWrite=true, got %v", err)
	}
	if err := validateSafeArgs([]string{"git", "push", "origin", "main"}, false, true); err != nil {
		t.Fatalf("expected git push allowed when allowGitWrite=true, got %v", err)
	}
	for _, bad := range [][]string{
		{"git", "push", "--exec=sh"},
		{"git", "fetch", "--upload-pack=sh"},
		{"git", "-c", "core.sshCommand=id", "status"},
		{"make", "test", "SHELL=/bin/sh"},
		{"npx", "cowsay"},
		{"go", "mod", "edit"},
	} {
		if err := validateSafeArgs(bad, false, true); err == nil {
			t.Errorf("expected dangerous cmd blocked: %v", bad)
		}
	}
}
