package ui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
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
		{http.MethodPost, "/api/ui/revoke-all", `{}`},
		{http.MethodPost, "/api/ui/vscode/toggle", `{"enabled":false}`},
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
