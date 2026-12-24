package oauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"helixmcp/internal/config"
)

func makePKCE(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func newTestOAuth(t *testing.T) (*config.Store, *Handler, string) {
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
	h := NewHandler(store, 39400, func() string { return "https://test.trycloudflare.com" })
	return store, h, master
}

func TestWellKnownAndOriginValidation(t *testing.T) {
	_, h, _ := newTestOAuth(t)

	// Protected resource metadata with forwarded https host.
	req := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource/p/candymatchgodot/mcp", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "demo.trycloudflare.com")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	var pr map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &pr); err != nil {
		t.Fatal(err)
	}
	if pr["resource"] != "https://demo.trycloudflare.com/p/candymatchgodot/mcp" {
		t.Fatalf("unexpected resource: %v", pr["resource"])
	}

	// Host header injection attempt must fall back cleanly.
	req2 := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil)
	req2.Header.Set("X-Forwarded-Proto", "https")
	req2.Header.Set("X-Forwarded-Host", `evil.com/"><script>alert(1)</script>`)
	req2.Host = "127.0.0.1:39400"
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusOK {
		t.Fatalf("status=%d", rr2.Code)
	}
	if strings.Contains(rr2.Body.String(), "evil.com") || strings.Contains(rr2.Body.String(), "<script>") {
		t.Fatalf("injected host leaked into metadata: %s", rr2.Body.String())
	}

	// OpenID configuration alias.
	req3 := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	rr3 := httptest.NewRecorder()
	h.ServeHTTP(rr3, req3)
	if rr3.Code != http.StatusOK || !strings.Contains(rr3.Body.String(), `"S256"`) {
		t.Fatalf("unexpected openid config: %d %s", rr3.Code, rr3.Body.String())
	}
}

func TestFullOAuthPKCEAndRevocationFlow(t *testing.T) {
	store, h, master := newTestOAuth(t)

	// 1. Reject invalid redirect URIs.
	for _, badURI := range []string{"javascript:alert(1)", "http://evil.example.com/cb", "https://user:pass@gemini.google.com/cb", "https://gemini.google.com/cb#frag"} {
		body, _ := json.Marshal(map[string]any{"client_name": "Bad", "redirect_uris": []string{badURI}})
		req := httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader(body))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for bad redirect_uri %q, got %d", badURI, rr.Code)
		}
	}

	// 2. Register valid Gemini client (confidential).
	regBody, _ := json.Marshal(map[string]any{
		"client_name":                "Gemini <Test>",
		"redirect_uris":              []string{"https://gemini.google.com/oauth/callback"},
		"token_endpoint_auth_method": "client_secret_basic",
	})
	regReq := httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader(regBody))
	regRR := httptest.NewRecorder()
	h.ServeHTTP(regRR, regReq)
	if regRR.Code != http.StatusCreated {
		t.Fatalf("register failed: %d %s", regRR.Code, regRR.Body.String())
	}
	var regResp struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := json.Unmarshal(regRR.Body.Bytes(), &regResp); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(regResp.ClientID, "hxc_") || !strings.HasPrefix(regResp.ClientSecret, "hxs_") {
		t.Fatalf("unexpected client creds: %+v", regResp)
	}

	verifier := "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	challenge := makePKCE(verifier)

	// 3. GET /oauth/authorize checks strict CSP & HTML escaping.
	q := url.Values{
		"client_id":             {regResp.ClientID},
		"redirect_uri":          {"https://gemini.google.com/oauth/callback"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st_123"},
	}
	getReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
	getRR := httptest.NewRecorder()
	h.ServeHTTP(getRR, getReq)
	if getRR.Code != http.StatusOK {
		t.Fatalf("GET authorize status=%d body=%s", getRR.Code, getRR.Body.String())
	}
	if csp := getRR.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("missing strict CSP: %q", csp)
	}
	if getRR.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options: DENY")
	}
	if strings.Contains(getRR.Body.String(), "Gemini <Test>") {
		t.Fatalf("client_name was not HTML-escaped")
	}

	// 4. POST /oauth/authorize with wrong master token returns 401.
	badForm := url.Values{
		"client_id":             {regResp.ClientID},
		"redirect_uri":          {"https://gemini.google.com/oauth/callback"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st_123"},
		"master_token":          {"hx_wrongtoken0000000000"},
		"action":                {"approve"},
	}
	badPost := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(badForm.Encode()))
	badPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badRR := httptest.NewRecorder()
	h.ServeHTTP(badRR, badPost)
	if badRR.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong token, got %d", badRR.Code)
	}

	// 5. POST /oauth/authorize with right token redirects 302 with code & state.
	okForm := badForm
	okForm.Set("master_token", master)
	okPost := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(okForm.Encode()))
	okPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okRR := httptest.NewRecorder()
	h.ServeHTTP(okRR, okPost)
	if okRR.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d body=%s", okRR.Code, okRR.Body.String())
	}
	loc, err := url.Parse(okRR.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "st_123" {
		t.Fatalf("unexpected redirect location: %s", loc.String())
	}

	// 6. Token exchange with wrong PKCE verifier fails (and consumes single-use code).
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://gemini.google.com/oauth/callback"},
		"code_verifier": {"wrongverifier_0123456789012345678901234567890123456"},
	}
	badTokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	badTokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badTokReq.SetBasicAuth(regResp.ClientID, regResp.ClientSecret)
	badTokRR := httptest.NewRecorder()
	h.ServeHTTP(badTokRR, badTokReq)
	if badTokRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad PKCE, got %d %s", badTokRR.Code, badTokRR.Body.String())
	}

	// Issue fresh code for valid exchange.
	okPost2 := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(okForm.Encode()))
	okPost2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okRR2 := httptest.NewRecorder()
	h.ServeHTTP(okRR2, okPost2)
	loc2, _ := url.Parse(okRR2.Header().Get("Location"))
	code2 := loc2.Query().Get("code")

	tokForm.Set("code", code2)
	tokForm.Set("code_verifier", verifier)
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth(regResp.ClientID, regResp.ClientSecret)
	tokRR := httptest.NewRecorder()
	h.ServeHTTP(tokRR, tokReq)
	if tokRR.Code != http.StatusOK {
		t.Fatalf("token exchange failed: %d %s", tokRR.Code, tokRR.Body.String())
	}
	var tokResp map[string]any
	if err := json.Unmarshal(tokRR.Body.Bytes(), &tokResp); err != nil {
		t.Fatal(err)
	}
	if _, hasExp := tokResp["expires_in"]; hasExp {
		t.Fatalf("expires_in must be omitted for persistent Gemini Web sessions")
	}
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if !strings.HasPrefix(accessTok, "hxo_") || !strings.HasPrefix(refreshTok, "hxr_") {
		t.Fatalf("unexpected token format: %v", tokResp)
	}

	// Verify auth.json never stores raw tokens.
	rawAuth, err := os.ReadFile(store.AuthPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawAuth), accessTok) || strings.Contains(string(rawAuth), refreshTok) || strings.Contains(string(rawAuth), master) {
		t.Fatalf("raw token leaked into auth.json!")
	}

	// 7. Refresh token rotation (via JSON body).
	refJSON, _ := json.Marshal(map[string]string{
		"grant_type":    "refresh_token",
		"refresh_token": refreshTok,
		"client_id":     regResp.ClientID,
		"client_secret": regResp.ClientSecret,
	})
	refReq := httptest.NewRequest(http.MethodPost, "/oauth/token", bytes.NewReader(refJSON))
	refReq.Header.Set("Content-Type", "application/json")
	refRR := httptest.NewRecorder()
	h.ServeHTTP(refRR, refReq)
	if refRR.Code != http.StatusOK {
		t.Fatalf("refresh failed: %d %s", refRR.Code, refRR.Body.String())
	}
	var refResp map[string]any
	_ = json.Unmarshal(refRR.Body.Bytes(), &refResp)
	newAccess, _ := refResp["access_token"].(string)
	if newAccess == "" || newAccess == accessTok {
		t.Fatalf("expected rotated access token")
	}
	if _, _, ok := store.VerifyBearerToken(accessTok); ok {
		t.Fatalf("old access token should be invalid after rotation")
	}
	if _, _, ok := store.VerifyBearerToken(newAccess); !ok {
		t.Fatalf("new access token should be valid")
	}

	// 8. Revoke all immediately invalidates token & refresh token.
	n, err := store.RevokeAllGrants()
	if err != nil || n != 1 {
		t.Fatalf("expected 1 revoked grant, got n=%d err=%v", n, err)
	}
	if _, _, ok := store.VerifyBearerToken(newAccess); ok {
		t.Fatalf("revoked access token must fail verification")
	}
}

func TestAuthorizeRateLimit(t *testing.T) {
	_, h, _ := newTestOAuth(t)
	regBody, _ := json.Marshal(map[string]any{
		"client_name":                "Limiter",
		"redirect_uris":              []string{"http://127.0.0.1:9999/cb"},
		"token_endpoint_auth_method": "none",
	})
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader(regBody)))
	var reg struct {
		ClientID string `json:"client_id"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &reg)

	form := url.Values{
		"client_id":             {reg.ClientID},
		"redirect_uri":          {"http://127.0.0.1:9999/cb"},
		"response_type":         {"code"},
		"code_challenge":        {makePKCE("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")},
		"code_challenge_method": {"S256"},
		"master_token":          {"hx_badbadbadbadbadbad"},
		"action":                {"approve"},
	}

	var got429 bool
	for i := 0; i < 12; i++ {
		req := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "203.0.113.10:12345"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatalf("expected 429 after repeated failed master token attempts")
	}
}

func TestAuthorizeOriginChecksDevTunnelAndRelay(t *testing.T) {
	_, h, master := newTestOAuth(t)
	h.getPublicURL = func() string { return "https://helixmcp-relay.example.workers.dev/u/alice" }

	regBody, _ := json.Marshal(map[string]any{
		"client_name":                "Gemini",
		"redirect_uris":              []string{"https://oauth-redirect.googleusercontent.com/r/test"},
		"token_endpoint_auth_method": "none",
	})
	regRR := httptest.NewRecorder()
	h.ServeHTTP(regRR, httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader(regBody)))
	var reg struct {
		ClientID string `json:"client_id"`
	}
	_ = json.Unmarshal(regRR.Body.Bytes(), &reg)

	challenge := makePKCE("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	form := url.Values{
		"client_id":             {reg.ClientID},
		"redirect_uri":          {"https://oauth-redirect.googleusercontent.com/r/test"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st_dt"},
		"master_token":          {master},
		"action":                {"approve"},
	}

	// 1. Microsoft devtunnel rewrites Origin -> http://localhost:39400 while setting X-Forwarded-Host.
	dtReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	dtReq.Host = "localhost:39400"
	dtReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	dtReq.Header.Set("X-Forwarded-Proto", "https")
	dtReq.Header.Set("X-Forwarded-Host", "c4qx9dgs-39400.inc1.devtunnels.ms")
	dtReq.Header.Set("Origin", "http://localhost:39400")
	dtReq.Header.Set("Sec-Fetch-Site", "same-origin")
	dtRR := httptest.NewRecorder()
	h.ServeHTTP(dtRR, dtReq)
	if dtRR.Code != http.StatusFound {
		t.Fatalf("devtunnel rewritten Origin should succeed (302), got %d: %s", dtRR.Code, dtRR.Body.String())
	}

	// 2. Relay URL with /u/<handle> path matches bare Origin https://helixmcp-relay.example.workers.dev.
	rlReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	rlReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rlReq.Header.Set("Origin", "https://helixmcp-relay.example.workers.dev")
	rlReq.Header.Set("Sec-Fetch-Site", "same-origin")
	rlRR := httptest.NewRecorder()
	h.ServeHTTP(rlRR, rlReq)
	if rlRR.Code != http.StatusFound {
		t.Fatalf("relay bare Origin should succeed (302), got %d: %s", rlRR.Code, rlRR.Body.String())
	}

	// 3. Attacker cross-site Origin MUST still be rejected with 403.
	evilReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	evilReq.Host = "localhost:39400"
	evilReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	evilReq.Header.Set("X-Forwarded-Proto", "https")
	evilReq.Header.Set("X-Forwarded-Host", "c4qx9dgs-39400.inc1.devtunnels.ms")
	evilReq.Header.Set("Origin", "https://evil.example.com")
	evilRR := httptest.NewRecorder()
	h.ServeHTTP(evilRR, evilReq)
	if evilRR.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for attacker Origin, got %d", evilRR.Code)
	}
}

func TestAuthorizeConsentPermissionsSecurity(t *testing.T) {
	store, h, master := newTestOAuth(t)

	regBody, _ := json.Marshal(map[string]any{
		"client_name":                "Claude Consent",
		"redirect_uris":              []string{"https://claude.ai/api/mcp/auth_callback"},
		"token_endpoint_auth_method": "none",
	})
	regRR := httptest.NewRecorder()
	h.ServeHTTP(regRR, httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader(regBody)))
	var reg struct {
		ClientID string `json:"client_id"`
	}
	_ = json.Unmarshal(regRR.Body.Bytes(), &reg)
	challenge := makePKCE("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")

	// 1. GET renders nonce-based strict CSP (no unsafe-eval, no blob:) and Pre-Allow AI Permissions controls.
	q := url.Values{
		"client_id":             {reg.ClientID},
		"redirect_uri":          {"https://claude.ai/api/mcp/auth_callback"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st_p"},
	}
	getRR := httptest.NewRecorder()
	h.ServeHTTP(getRR, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil))
	if getRR.Code != http.StatusOK {
		t.Fatalf("GET /oauth/authorize status=%d", getRR.Code)
	}
	csp := getRR.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'nonce-") || strings.Contains(csp, "unsafe-eval") || strings.Contains(csp, "blob:") {
		t.Fatalf("unexpected authorize CSP: %q", csp)
	}
	body := getRR.Body.String()
	for _, want := range []string{
		`name="permissions_submitted" value="1"`,
		`name="perm_read"`,
		`name="perm_full_shell"`,
		`name="perm_all_folders"`,
		`Allow All (Full Dev)`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("consent page missing %q", want)
		}
	}

	postForm := func(vals url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	base := url.Values{
		"client_id":             {reg.ClientID},
		"redirect_uri":          {"https://claude.ai/api/mcp/auth_callback"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st_p"},
		"permissions_submitted": {"1"},
		"perm_read":             {"1"},
		"perm_write":            {"1"},
		"perm_delete":           {"1"},
		"perm_git_write":        {"1"},
		"perm_full_shell":       {"1"},
		"perm_env_files":        {"1"},
		"perm_all_folders":      {"1"},
		"perm_pre_approve":      {"1"},
	}

	// 2. Deny must NOT mutate config.json.
	denyVals := cloneValues(base)
	denyVals.Set("action", "deny")
	denyVals.Set("master_token", master)
	if rr := postForm(denyVals); rr.Code != http.StatusFound {
		t.Fatalf("deny status=%d", rr.Code)
	}
	raw, _ := store.LoadRawConfig()
	if perms, mode := raw.EffectivePermissions(""); perms.Preset != "balanced" || mode != "safe" {
		t.Fatalf("deny mutated config: %+v mode=%s", perms, mode)
	}

	// 3. Invalid master token must NOT mutate config.json.
	badVals := cloneValues(base)
	badVals.Set("action", "approve")
	badVals.Set("master_token", "hx_wrongtoken0000000000")
	if rr := postForm(badVals); rr.Code != http.StatusUnauthorized {
		t.Fatalf("bad token status=%d", rr.Code)
	}
	raw, _ = store.LoadRawConfig()
	if perms, mode := raw.EffectivePermissions(""); perms.Preset != "balanced" || mode != "safe" {
		t.Fatalf("invalid token mutated config: %+v mode=%s", perms, mode)
	}

	// 4. Approve WITH valid master token & permissions_submitted=1 persists full preset.
	okVals := cloneValues(base)
	okVals.Set("action", "approve")
	okVals.Set("master_token", master)
	if rr := postForm(okVals); rr.Code != http.StatusFound {
		t.Fatalf("approve status=%d body=%s", rr.Code, rr.Body.String())
	}
	raw, _ = store.LoadRawConfig()
	if perms, mode := raw.EffectivePermissions(""); perms.Preset != "full" || mode != "dev" || !perms.AllowEnvFiles || !perms.AllowAllFolders {
		t.Fatalf("expected full/dev persisted after valid approve, got %+v mode=%s", perms, mode)
	}

	// 5. Approve WITHOUT permissions_submitted leaves existing permissions untouched!
	legacyVals := url.Values{
		"client_id":             {reg.ClientID},
		"redirect_uri":          {"https://claude.ai/api/mcp/auth_callback"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st_p"},
		"action":                {"approve"},
		"master_token":          {master},
	}
	if rr := postForm(legacyVals); rr.Code != http.StatusFound {
		t.Fatalf("legacy approve status=%d", rr.Code)
	}
	raw, _ = store.LoadRawConfig()
	if perms, mode := raw.EffectivePermissions(""); perms.Preset != "full" || mode != "dev" {
		t.Fatalf("legacy approve without permissions_submitted overwrote config: %+v mode=%s", perms, mode)
	}
}

func cloneValues(in url.Values) url.Values {
	out := make(url.Values, len(in))
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}
