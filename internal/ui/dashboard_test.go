package ui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"helixmcp/internal/config"
	"helixmcp/internal/tunnel"
)

func setupTestDashboard(t *testing.T) (*config.Store, *Dashboard, string) {
	t.Helper()
	store, err := config.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	master, _, err := store.Init([]string{t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	sup := tunnel.NewSupervisor(tunnel.Options{Mode: "off", Port: 39400, Store: store}, nil)
	dash, err := NewDashboard(store, sup, 39400)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dash.Close)
	return store, dash, master
}

var csrfMetaRe = regexp.MustCompile(`meta name="helix-csrf" content="([a-f0-9]+)"`)

func TestDashboardLoopbackAndCSRFProtection(t *testing.T) {
	store, dash, master := setupTestDashboard(t)

	// 1. Proxied/relayed/non-loopback requests MUST return 403 LOOPBACK_ONLY.
	blockedCases := []struct {
		name   string
		path   string
		remote string
		header map[string]string
	}{
		{"remote_ip", "/", "203.0.113.10:5555", nil},
		{"relay_header_root", "/", "127.0.0.1:5555", map[string]string{"X-Helix-Relay": "1"}},
		{"relay_header_api", "/api/ui/state", "127.0.0.1:5555", map[string]string{"X-Helix-Relay": "1"}},
		{"cf_ray", "/", "127.0.0.1:5555", map[string]string{"Cf-Ray": "8f123abc-DEL"}},
		{"xff", "/api/ui/state", "127.0.0.1:5555", map[string]string{"X-Forwarded-For": "198.51.100.1"}},
		{"xfh", "/", "127.0.0.1:5555", map[string]string{"X-Forwarded-Host": "mcp.example.com"}},
	}
	for _, tc := range blockedCases {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.RemoteAddr = tc.remote
		for k, v := range tc.header {
			req.Header.Set(k, v)
		}
		rr := httptest.NewRecorder()
		dash.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "LOOPBACK_ONLY") {
			t.Fatalf("%s: expected 403 LOOPBACK_ONLY, got %d %s", tc.name, rr.Code, rr.Body.String())
		}
	}

	// 2. Direct 127.0.0.1 GET / returns 200 HTML with embedded CSRF token.
	getReq := httptest.NewRequest(http.MethodGet, "/", nil)
	getReq.RemoteAddr = "127.0.0.1:51234"
	getRR := httptest.NewRecorder()
	dash.ServeHTTP(getRR, getReq)
	if getRR.Code != http.StatusOK {
		t.Fatalf("GET / status=%d body=%s", getRR.Code, getRR.Body.String())
	}
	m := csrfMetaRe.FindStringSubmatch(getRR.Body.String())
	if len(m) < 2 {
		t.Fatalf("CSRF meta token missing from dashboard HTML")
	}
	csrf := m[1]

	// 3. /api/ui/token & POST routes reject missing CSRF token.
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/ui/token", ""},
		{http.MethodPost, "/api/ui/mode", `{"mode":"quick"}`},
		{http.MethodPost, "/api/ui/permissions", `{"preset":"full"}`},
		{http.MethodPost, "/api/ui/revoke-all", `{}`},
		{http.MethodPost, "/api/ui/vscode/toggle", `{"enabled":false}`},
		{http.MethodPost, "/api/ui/devtunnel/login", `{"provider":"github"}`},
		{http.MethodPost, "/api/ui/devtunnel/logout", `{}`},
		{http.MethodPost, "/api/ui/cloudflare/login", `{}`},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.RemoteAddr = "127.0.0.1:51234"
		rr := httptest.NewRecorder()
		dash.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("expected 403 without CSRF on %s %s, got %d", tc.method, tc.path, rr.Code)
		}
	}

	// 4. Valid CSRF reveals master token and rejects cross-site Sec-Fetch-Site.
	tokReq := httptest.NewRequest(http.MethodGet, "/api/ui/token", nil)
	tokReq.RemoteAddr = "127.0.0.1:51234"
	tokReq.Header.Set("X-Helix-CSRF", csrf)
	tokReq.Header.Set("Sec-Fetch-Site", "same-origin")
	tokRR := httptest.NewRecorder()
	dash.ServeHTTP(tokRR, tokReq)
	if tokRR.Code != http.StatusOK || !strings.Contains(tokRR.Body.String(), master) {
		t.Fatalf("token reveal failed: %d %s", tokRR.Code, tokRR.Body.String())
	}

	csReq := httptest.NewRequest(http.MethodPost, "/api/ui/revoke-all", strings.NewReader("{}"))
	csReq.RemoteAddr = "127.0.0.1:51234"
	csReq.Header.Set("X-Helix-CSRF", csrf)
	csReq.Header.Set("Sec-Fetch-Site", "cross-site")
	csRR := httptest.NewRecorder()
	dash.ServeHTTP(csRR, csReq)
	if csRR.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site POST, got %d", csRR.Code)
	}

	// 5. Mode switch to relay persists handle + generates secret + keeps config clean.
	modeBody, _ := json.Marshal(map[string]string{
		"mode":         "relay",
		"relay_handle": "mydevbox",
		"relay_url":    "http://127.0.0.1:1",
	})
	modeReq := httptest.NewRequest(http.MethodPost, "/api/ui/mode", bytes.NewReader(modeBody))
	modeReq.RemoteAddr = "127.0.0.1:51234"
	modeReq.Header.Set("X-Helix-CSRF", csrf)
	modeRR := httptest.NewRecorder()
	dash.ServeHTTP(modeRR, modeReq)
	if modeRR.Code != http.StatusOK {
		t.Fatalf("mode switch failed: %d %s", modeRR.Code, modeRR.Body.String())
	}
	cfg, _ := store.LoadRawConfig()
	if cfg.TunnelMode != "relay" || cfg.RelayHandle != "mydevbox" || len(cfg.RelaySecret) < 32 {
		t.Fatalf("unexpected persisted relay config: %+v", cfg)
	}

	// Switch back to off so test exits cleanly.
	offReq := httptest.NewRequest(http.MethodPost, "/api/ui/mode", strings.NewReader(`{"mode":"off"}`))
	offReq.RemoteAddr = "127.0.0.1:51234"
	offReq.Header.Set("X-Helix-CSRF", csrf)
	offRR := httptest.NewRecorder()
	dash.ServeHTTP(offRR, offReq)
	if offRR.Code != http.StatusOK {
		t.Fatalf("mode off failed: %d", offRR.Code)
	}
}

func TestDashboardV21StateAndLoginValidation(t *testing.T) {
	_, dash, _ := setupTestDashboard(t)

	// Fetch CSRF token from loopback HTML.
	getReq := httptest.NewRequest(http.MethodGet, "/", nil)
	getReq.RemoteAddr = "127.0.0.1:51235"
	getRR := httptest.NewRecorder()
	dash.ServeHTTP(getRR, getReq)
	if getRR.Code != http.StatusOK {
		t.Fatalf("GET / status=%d", getRR.Code)
	}
	m := csrfMetaRe.FindStringSubmatch(getRR.Body.String())
	if len(m) < 2 {
		t.Fatalf("CSRF meta token missing")
	}
	csrf := m[1]

	// Ensure dashboard HTML contains beginner v2.1 UX elements.
	html := getRR.Body.String()
	for _, want := range []string{
		"Recommended · Zero Login",
		"1-Click Deploy Worker on Cloudflare",
		"1-Click Sign in with GitHub",
		"Sign in with Microsoft",
		"Copy Code &amp; Open Sign-In Page",
		"1-Click Link Cloudflare Account",
		"Open Cloudflare Authorization Page",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("dashboard HTML missing %q", want)
		}
	}

	// Verify /api/ui/state returns v2.2.0 fields.
	stReq := httptest.NewRequest(http.MethodGet, "/api/ui/state", nil)
	stReq.RemoteAddr = "127.0.0.1:51235"
	stRR := httptest.NewRecorder()
	dash.ServeHTTP(stRR, stReq)
	if stRR.Code != http.StatusOK {
		t.Fatalf("GET /api/ui/state status=%d body=%s", stRR.Code, stRR.Body.String())
	}
	var st map[string]any
	if err := json.Unmarshal(stRR.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if st["version"] != "2.2.0" {
		t.Fatalf("expected version 2.2.0, got %v", st["version"])
	}
	if st["cmd_mode"] != "safe" {
		t.Fatalf("expected default cmd_mode safe, got %v", st["cmd_mode"])
	}
	if perms, ok := st["permissions"].(map[string]any); !ok || perms["preset"] != "balanced" {
		t.Fatalf("expected default balanced permissions object, got %v", st["permissions"])
	}
	wantOSArch := runtime.GOOS + "/" + runtime.GOARCH
	if st["os_arch"] != wantOSArch {
		t.Fatalf("expected os_arch %q, got %v", wantOSArch, st["os_arch"])
	}
	if _, ok := st["devtunnel_login"].(map[string]any); !ok {
		t.Fatalf("missing devtunnel_login object: %v", st["devtunnel_login"])
	}
	if _, ok := st["cloudflare_cert_ready"].(bool); !ok {
		t.Fatalf("missing cloudflare_cert_ready bool: %v", st["cloudflare_cert_ready"])
	}
	if _, ok := st["cloudflare_login"].(map[string]any); !ok {
		t.Fatalf("missing cloudflare_login object: %v", st["cloudflare_login"])
	}

	// Reject invalid provider with 400.
	badReq := httptest.NewRequest(http.MethodPost, "/api/ui/devtunnel/login", strings.NewReader(`{"provider":"invalid"}`))
	badReq.RemoteAddr = "127.0.0.1:51235"
	badReq.Header.Set("X-Helix-CSRF", csrf)
	badRR := httptest.NewRecorder()
	dash.ServeHTTP(badRR, badReq)
	if badRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid provider, got %d %s", badRR.Code, badRR.Body.String())
	}

	// Verify proxied/relay requests to new login and permissions routes return 403 LOOPBACK_ONLY.
	for _, path := range []string{"/api/ui/devtunnel/login", "/api/ui/devtunnel/logout", "/api/ui/cloudflare/login", "/api/ui/permissions"} {
		preq := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		preq.RemoteAddr = "127.0.0.1:51235"
		preq.Header.Set("X-Helix-Relay", "1")
		preq.Header.Set("X-Helix-CSRF", csrf)
		prr := httptest.NewRecorder()
		dash.ServeHTTP(prr, preq)
		if prr.Code != http.StatusForbidden || !strings.Contains(prr.Body.String(), "LOOPBACK_ONLY") {
			t.Fatalf("%s proxy block failed: %d %s", path, prr.Code, prr.Body.String())
		}
	}
}

func TestDashboardPermissionsAPI(t *testing.T) {
	store, dash, _ := setupTestDashboard(t)

	getReq := httptest.NewRequest(http.MethodGet, "/", nil)
	getReq.RemoteAddr = "127.0.0.1:51236"
	getRR := httptest.NewRecorder()
	dash.ServeHTTP(getRR, getReq)
	html := getRR.Body.String()
	for _, want := range []string{
		"Permissions &amp; AI Capabilities",
		"Full Developer Access — Allow All",
		"Full Developer Shell (npm/pip/go/git/scripts)",
		"Project .env &amp; Config Files",
		"Any Folder in Home Directory",
		"Pre-Approve Tools for Gemini / ChatGPT / Claude",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("dashboard HTML missing %q", want)
		}
	}
	m := csrfMetaRe.FindStringSubmatch(html)
	if len(m) < 2 {
		t.Fatalf("CSRF meta token missing")
	}
	csrf := m[1]

	postPerms := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/ui/permissions", strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:51236"
		req.Header.Set("X-Helix-CSRF", csrf)
		rr := httptest.NewRecorder()
		dash.ServeHTTP(rr, req)
		return rr
	}

	// 1. Preset "full" updates config.json immediately.
	rr := postPerms(`{"preset":"full"}`)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"preset":"full"`) || !strings.Contains(rr.Body.String(), `"cmd_mode":"dev"`) {
		t.Fatalf("full preset failed: %d %s", rr.Code, rr.Body.String())
	}
	raw, _ := store.LoadRawConfig()
	if perms, mode := raw.EffectivePermissions(""); perms.Preset != "full" || mode != "dev" || !perms.AllowEnvFiles || !perms.AllowAllFolders {
		t.Fatalf("unexpected persisted full perms: %+v mode=%s", perms, mode)
	}

	// 2. Explicit field toggle switches preset to "custom".
	rr = postPerms(`{"allow_env_files":false}`)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"preset":"custom"`) {
		t.Fatalf("custom toggle failed: %d %s", rr.Code, rr.Body.String())
	}

	// 3. Preset "readonly" switches cmd_mode to "off" and disables writes.
	rr = postPerms(`{"preset":"readonly"}`)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"preset":"readonly"`) || !strings.Contains(rr.Body.String(), `"cmd_mode":"off"`) {
		t.Fatalf("readonly preset failed: %d %s", rr.Code, rr.Body.String())
	}

	// 4. Reject invalid preset and invalid cmd_mode with 400.
	if rr := postPerms(`{"preset":"bogus"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid preset, got %d", rr.Code)
	}
	if rr := postPerms(`{"cmd_mode":"root"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid cmd_mode, got %d", rr.Code)
	}
}
