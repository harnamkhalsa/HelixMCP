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
