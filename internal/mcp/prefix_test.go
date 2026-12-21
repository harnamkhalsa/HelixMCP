package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestPrefixAwareOAuthAndMCPFlow(t *testing.T) {
	_, srv, _, master := setupTestServer(t)

	const base = "/u/jasveer"
	const origin = "https://helixmcp-relay.example.workers.dev"

	setProxy := func(r *http.Request) {
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Forwarded-Host", "helixmcp-relay.example.workers.dev")
		r.Header.Set("X-Helix-Base-Path", base)
	}

	// 1. Unauthenticated /mcp returns 401 with prefix-aware resource_metadata.
	unauthReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	setProxy(unauthReq)
	unauthRR := httptest.NewRecorder()
	srv.ServeHTTP(unauthRR, unauthReq)
	if unauthRR.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", unauthRR.Code)
	}
	wantWW := `Bearer resource_metadata="` + origin + `/.well-known/oauth-protected-resource` + base + `/mcp"`
	if got := unauthRR.Header().Get("WWW-Authenticate"); got != wantWW {
		t.Fatalf("WWW-Authenticate mismatch:\n got: %s\nwant: %s", got, wantWW)
	}

	// 2. Invalid X-Helix-Base-Path must be ignored cleanly.
	badBPReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	badBPReq.Header.Set("X-Forwarded-Proto", "https")
	badBPReq.Header.Set("X-Forwarded-Host", "helixmcp-relay.example.workers.dev")
	badBPReq.Header.Set("X-Helix-Base-Path", "/u/../../evil")
	badBPRR := httptest.NewRecorder()
	srv.ServeHTTP(badBPRR, badBPReq)
	if strings.Contains(badBPRR.Header().Get("WWW-Authenticate"), "evil") {
		t.Fatalf("invalid X-Helix-Base-Path leaked: %s", badBPRR.Header().Get("WWW-Authenticate"))
	}

	// 3. /.well-known/oauth-protected-resource (via header and via suffix).
	for _, path := range []string{
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-protected-resource/mcp",
		"/.well-known/oauth-protected-resource/u/jasveer/mcp",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		setProxy(req)
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", path, rr.Code, rr.Body.String())
		}
		var pr map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &pr); err != nil {
			t.Fatal(err)
		}
		if pr["resource"] != origin+base+"/mcp" {
			t.Fatalf("%s resource=%v want %s", path, pr["resource"], origin+base+"/mcp")
		}
		as, _ := pr["authorization_servers"].([]any)
		if len(as) != 1 || as[0] != origin+base {
			t.Fatalf("%s authorization_servers=%v want [%s]", path, as, origin+base)
		}
	}

	// 4. /.well-known/oauth-authorization-server & openid-configuration.
	for _, path := range []string{
		"/.well-known/oauth-authorization-server",
		"/.well-known/oauth-authorization-server/u/jasveer",
		"/.well-known/openid-configuration",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		setProxy(req)
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s status=%d", path, rr.Code)
		}
		var md map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &md); err != nil {
			t.Fatal(err)
		}
		if md["issuer"] != origin+base {
			t.Fatalf("%s issuer=%v", path, md["issuer"])
		}
		if md["authorization_endpoint"] != origin+base+"/oauth/authorize" {
			t.Fatalf("%s authorization_endpoint=%v", path, md["authorization_endpoint"])
		}
		if md["token_endpoint"] != origin+base+"/oauth/token" {
			t.Fatalf("%s token_endpoint=%v", path, md["token_endpoint"])
		}
		if md["registration_endpoint"] != origin+base+"/oauth/register" {
			t.Fatalf("%s registration_endpoint=%v", path, md["registration_endpoint"])
		}
	}

	// 5. Full flow via direct /u/jasveer/... paths (no header needed).
	regBody, _ := json.Marshal(map[string]any{
		"client_name":                "Prefix Gemini",
		"redirect_uris":              []string{"https://gemini.google.com/oauth/callback"},
		"token_endpoint_auth_method": "none",
	})
	regReq := httptest.NewRequest(http.MethodPost, base+"/oauth/register", bytes.NewReader(regBody))
	regReq.Header.Set("X-Forwarded-Proto", "https")
	regReq.Header.Set("X-Forwarded-Host", "helixmcp-relay.example.workers.dev")
	regRR := httptest.NewRecorder()
	srv.ServeHTTP(regRR, regReq)
	if regRR.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", regRR.Code, regRR.Body.String())
	}
	var reg struct {
		ClientID string `json:"client_id"`
	}
	_ = json.Unmarshal(regRR.Body.Bytes(), &reg)

	verifier := "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	q := url.Values{
		"client_id":             {reg.ClientID},
		"redirect_uri":          {"https://gemini.google.com/oauth/callback"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"pfx_1"},
	}
	getAuthReq := httptest.NewRequest(http.MethodGet, base+"/oauth/authorize?"+q.Encode(), nil)
	getAuthReq.Header.Set("X-Forwarded-Proto", "https")
	getAuthReq.Header.Set("X-Forwarded-Host", "helixmcp-relay.example.workers.dev")
	getAuthRR := httptest.NewRecorder()
	srv.ServeHTTP(getAuthRR, getAuthReq)
	if getAuthRR.Code != http.StatusOK {
		t.Fatalf("GET authorize: %d %s", getAuthRR.Code, getAuthRR.Body.String())
	}
	wantAction := `action="/u/jasveer/oauth/authorize"`
	if !strings.Contains(getAuthRR.Body.String(), wantAction) {
		t.Fatalf("authorize form missing %s", wantAction)
	}

	form := url.Values{
		"client_id":             {reg.ClientID},
		"redirect_uri":          {"https://gemini.google.com/oauth/callback"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"pfx_1"},
		"master_token":          {master},
		"action":                {"approve"},
	}
	postAuthReq := httptest.NewRequest(http.MethodPost, base+"/oauth/authorize", strings.NewReader(form.Encode()))
	postAuthReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postAuthReq.Header.Set("X-Forwarded-Proto", "https")
	postAuthReq.Header.Set("X-Forwarded-Host", "helixmcp-relay.example.workers.dev")
	postAuthReq.Header.Set("Origin", origin)
	postAuthRR := httptest.NewRecorder()
	srv.ServeHTTP(postAuthRR, postAuthReq)
	if postAuthRR.Code != http.StatusFound {
		t.Fatalf("POST authorize: %d %s", postAuthRR.Code, postAuthRR.Body.String())
	}
	loc, _ := url.Parse(postAuthRR.Header().Get("Location"))
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("missing auth code in redirect %s", loc.String())
	}

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {reg.ClientID},
		"code":          {code},
		"redirect_uri":  {"https://gemini.google.com/oauth/callback"},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, base+"/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRR := httptest.NewRecorder()
	srv.ServeHTTP(tokRR, tokReq)
	if tokRR.Code != http.StatusOK {
		t.Fatalf("token exchange: %d %s", tokRR.Code, tokRR.Body.String())
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(tokRR.Body.Bytes(), &tokResp)

	// 6. Call /u/jasveer/mcp ping with issued Bearer token.
	pingReq := httptest.NewRequest(http.MethodPost, base+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"ping"}`))
	pingReq.Header.Set("Content-Type", "application/json")
	pingReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	pingRR := httptest.NewRecorder()
	srv.ServeHTTP(pingRR, pingReq)
	if pingRR.Code != http.StatusOK || !strings.Contains(pingRR.Body.String(), `"id":7`) {
		t.Fatalf("/u/jasveer/mcp ping failed: %d %s", pingRR.Code, pingRR.Body.String())
	}
}
