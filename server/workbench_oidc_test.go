package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// All fixture requests use a local RoundTripper, never a socket or issuer.
type fixtureOIDC struct {
	recoveryFixture
	key                *rsa.PrivateKey
	subject, workspace string
	disabled           bool
	calls              int
}

func newFixtureOIDC(t *testing.T) *fixtureOIDC {
	t.Helper()
	t.Setenv("OMNIFORGE_WORKBENCH_OIDC", "1")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixtureOIDC{recoveryFixture: newRecoveryFixture(t), key: key, subject: uuid.NewString(), workspace: uuid.NewString()}
	return f
}

func (f *fixtureOIDC) configure(t *testing.T, verified bool) {
	t.Helper()
	o := f.s.owner
	data, err := json.Marshal(map[string]any{
		"issuer": oidcIssuer, "client_id": oidcClientID, "callback": testOwnerOrigin + oidcCallback,
		"principal_id": testPairID, "workspace_id": f.workspace, "backup_verified": verified,
		"kid": "synthetic", "n": base64.RawURLEncoding.EncodeToString(f.key.N.Bytes()), "e": "AQAB",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(o.profile), "oidc.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	o.oidc = loadWorkbenchOIDC(o.profile, o.pair)
	if verified {
		if o.oidc.provider == nil {
			t.Fatal("valid fixture profile denied")
		}
		o.oidc.provider.client.Transport = defenseTransport(func(r *http.Request) (*http.Response, error) {
			f.calls++
			if r.Header.Get("Cookie") != "" || r.Header.Get("X-OmniForge-Session") != "" || r.Header.Get("X-OmniForge-Principal") != "" {
				t.Fatal("browser or pairing headers forwarded to issuer")
			}
			var value any
			status := 200
			switch r.Method + " " + r.URL.String() {
			case "POST " + oidcEndpoint + "token":
				flow := o.oidc.flow
				if r.ParseForm() != nil || r.Form.Get("code_verifier") != flow.verifier || r.Form.Get("code") != "fixture-code" ||
					r.Form.Get("client_id") != oidcClientID || r.Form.Get("redirect_uri") != testOwnerOrigin+oidcCallback ||
					r.Form.Get("grant_type") != "authorization_code" || len(r.Form) != 5 {
					t.Fatal("incorrect local token exchange")
				}
				value = map[string]any{"token_type": "Bearer", "expires_in": 300, "access_token": "fixture-access",
					"id_token": f.id(t, flow, nil)}
			case "GET " + oidcEndpoint + "userinfo":
				if r.Header.Get("Authorization") != "Bearer fixture-access" {
					t.Fatal("userinfo missing access credentials")
				}
				if f.disabled {
					status = 401
				}
				value = map[string]any{"sub": f.subject, "workbench_workspace": f.workspace}
			default:
				t.Fatal("unexpected issuer destination")
			}
			data, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
				Body: io.NopCloser(strings.NewReader(string(data)))}, nil
		})
	}
}

func (f *fixtureOIDC) id(t *testing.T, flow *oidcFlow, overrides jwt.MapClaims) string {
	t.Helper()
	claims := jwt.MapClaims{"iss": oidcIssuer, "sub": f.subject, "nonce": flow.nonce, "azp": oidcClientID, "typ": "ID",
		"iat": time.Now().Unix(), "exp": time.Now().Unix() + 240, "aud": oidcClientID, "workbench_workspace": f.workspace,
		"email": "same-invented-account@example.invalid"}
	for k, v := range overrides {
		claims[k] = v
	}
	id := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	id.Header["kid"] = "synthetic"
	raw, err := id.SignedString(f.key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f *fixtureOIDC) post(path, body string, local bool) *http.Request {
	r := ownerRequest("POST", oidcBase+path, body, nil)
	if local {
		r = generationRequest("POST", oidcBase+path, body, f.cookie, f.meta)
	}
	r.Header.Set("Idempotency-Key", uuid.NewString())
	return r
}

func (f *fixtureOIDC) begin(t *testing.T, link bool) *http.Request {
	t.Helper()
	body := `{"purpose":"login"}`
	if link {
		body = `{"purpose":"link","expected_revision":0}`
	}
	w := serveOwner(t, f.h, f.post("start", body, link), 200)
	var payload map[string]string
	if json.Unmarshal(w.Body.Bytes(), &payload) != nil || len(payload) != 1 {
		t.Fatal("invalid start response")
	}
	u, err := url.Parse(payload["authorization_url"])
	if err != nil || !strings.HasPrefix(u.String(), oidcEndpoint+"auth?") {
		t.Fatal("wrong authorization destination")
	}
	q := u.Query()
	hash := sha256.Sum256([]byte(f.s.owner.oidc.flow.verifier))
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(hash[:]) ||
		len(q.Get("state")) != 43 || len(q.Get("nonce")) != 43 || q.Get("nonce") == q.Get("state") ||
		q.Get("prompt") != "login" || q.Get("redirect_uri") != testOwnerOrigin+oidcCallback {
		t.Fatal("missing explicit local authorization controls")
	}
	callback := url.Values{"state": {q.Get("state")}, "iss": {oidcIssuer}, "code": {"fixture-code"}, "session_state": {"fixture"}}
	r := ownerRequest("GET", oidcCallback+"?"+callback.Encode(), "", nil)
	r.Header.Del("Origin")
	r.Header.Set("Sec-Fetch-Site", "same-site")
	r.AddCookie(w.Result().Cookies()[0])
	if link {
		r.AddCookie(f.cookie)
	}
	return r
}

func (f *fixtureOIDC) link(t *testing.T) {
	t.Helper()
	f.enroll(t, 0)
	f.configure(t, true)
	callback := f.begin(t, true)
	bad := callback.Clone(t.Context())
	bad.Header.Del("Cookie")
	serveOwner(t, f.h, bad, 403)
	bad = callback.Clone(t.Context())
	bad.URL.RawQuery += "&state=duplicate"
	serveOwner(t, f.h, bad, 403)
	if f.calls != 0 {
		t.Fatal("invalid browser proof reached provider")
	}
	w := serveOwner(t, f.h, callback, 303)
	if w.Header().Get("Location") != "/cases/" || w.Body.Len() != 0 || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("unexpected callback target or content")
	}
	serveOwner(t, f.h, callback, 403)
	navigation := callback.Clone(t.Context())
	navigation.Header.Set("Sec-Fetch-Mode", "navigate")
	refusal := serveOwner(t, f.h, navigation, 303)
	if refusal.Header().Get("Location") != "/login/?identity=unavailable" || refusal.Body.Len() != 0 {
		t.Fatal("browser callback did not clear temporary authorization data")
	}
	if _, ok, _ := f.s.m.pg.GetSetting(oidcSetting); ok {
		t.Fatal("callback silently linked an account")
	}
	w = serveOwner(t, f.h, generationRequest("GET", oidcBase+"status", "", f.cookie, f.meta), 200)
	var payload struct {
		Pending map[string]string `json:"pending"`
	}
	if json.Unmarshal(w.Body.Bytes(), &payload) != nil || payload.Pending["issuer"] != oidcIssuer ||
		payload.Pending["subject"] != f.subject || len(payload.Pending["link_token"]) != 43 {
		t.Fatal("missing link review")
	}
	body := fmt.Sprintf(`{"current_password":"test-local-only","link_token":%q,"expected_revision":0}`, payload.Pending["link_token"])
	serveOwner(t, f.h, f.post("link", strings.Replace(body, "test-local-only", "incorrect", 1), true), 403)
	serveOwner(t, f.h, f.post("link", body, true), 200)
	serveOwner(t, f.h, f.post("link", body, true), 403)
	raw, ok, _ := f.s.m.pg.GetSetting(oidcSetting)
	if !ok || strings.Contains(raw, f.subject) || strings.Contains(raw, "fixture-access") || strings.Contains(raw, "example.invalid") {
		t.Fatal("unexpected durable owner data")
	}
	serveOwner(t, f.h, generationRequest("POST", "/api/auth/logout", "", f.cookie, f.meta), 200)
}

func TestWorkbenchOIDCBackupRecoveryAndTokenChecks(t *testing.T) {
	f := newFixtureOIDC(t)
	f.configure(t, false)
	const start = `{"purpose":"link","expected_revision":0}`
	serveOwner(t, f.h, f.post("start", start, true), 403)
	f.configure(t, true)
	serveOwner(t, f.h, f.post("start", start, true), 403)
	if f.calls != 0 {
		t.Fatal("issuer contacted before local prerequisites")
	}
	provider := f.s.owner.oidc.provider
	flow := &oidcFlow{nonce: oidcSecret(), started: time.Now()}
	id := f.id(t, flow, nil)
	if provider.verifyID(id, "fixture-access", flow) == nil {
		t.Fatal("valid synthetic ID token denied")
	}
	for _, override := range []jwt.MapClaims{
		{"iss": oidcIssuer + "/other"}, {"nonce": "wrong"}, {"workbench_workspace": uuid.NewString()},
		{"exp": time.Now().Unix() - 1}, {"exp": time.Now().Unix() + 600}, {"iat": time.Now().Unix() + 60},
		{"aud": []string{oidcClientID, "extra"}}, {"azp": "different"}, {"typ": "Bearer"}, {"sub": "not-a-uuid"},
		{"at_hash": "unbound"}, {"nbf": time.Now().Unix() + 60},
	} {
		if provider.verifyID(f.id(t, flow, override), "fixture-access", flow) != nil {
			t.Fatal("unexpected token accepted")
		}
	}
	parts := strings.Split(id, ".")
	parts[2] = base64.RawURLEncoding.EncodeToString(make([]byte, 256))
	if provider.verifyID(strings.Join(parts, "."), "fixture-access", flow) != nil {
		t.Fatal("invalid signature accepted")
	}
}

func TestWorkbenchOIDCExplicitLinkAndDisabledAccount(t *testing.T) {
	f := newFixtureOIDC(t)
	f.link(t)
	sub := f.subject
	f.subject = uuid.NewString()
	serveOwner(t, f.h, f.begin(t, false), 403)
	f.subject = sub
	w := serveOwner(t, f.h, f.begin(t, false), 303)
	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == f.s.owner.cookieName() {
			cookie = c
		}
	}
	if cookie == nil || f.s.owner.active.federated == nil || time.Until(f.s.owner.active.expires) > 5*time.Minute {
		t.Fatal("missing bounded federated session")
	}
	serveOwner(t, f.h, ownerRequest("GET", "/api/auth/session", "", cookie), 200)
	f.disabled = true
	serveOwner(t, f.h, ownerRequest("GET", "/api/auth/session", "", cookie), 401)
	f.disabled = false
	serveOwner(t, f.h, ownerRequest("GET", "/api/auth/session", "", cookie), 401)
	// Local access and unlinking stay available during an issuer outage.
	f.disabled = true
	calls := f.calls
	login := serveOwner(t, f.h, ownerRequest("POST", "/api/auth/login", testLogin, nil), 200)
	f.cookie = login.Result().Cookies()[0]
	if json.Unmarshal(login.Body.Bytes(), &f.meta) != nil {
		t.Fatal("invalid local sign-in")
	}
	serveOwner(t, f.h, f.post("unlink", `{"current_password":"test-local-only","expected_revision":1}`, true), 200)
	serveOwner(t, f.h, f.post("start", `{"purpose":"login"}`, false), 403)
	if f.calls != calls {
		t.Fatal("local owner depended on issuer")
	}
}

func TestWorkbenchOIDCLogoutCancelsPendingCallback(t *testing.T) {
	f := newFixtureOIDC(t)
	f.enroll(t, 0)
	f.configure(t, true)
	request := f.begin(t, true)
	serveOwner(t, f.h, generationRequest("POST", "/api/auth/logout", "", f.cookie, f.meta), 200)
	serveOwner(t, f.h, request, 403)
	if f.calls != 0 {
		t.Fatal("retired session reached token exchange")
	}
}

func TestWorkbenchOIDCExpiryAndLogout(t *testing.T) {
	f := newFixtureOIDC(t)
	f.link(t)
	expired := f.begin(t, false)
	f.s.owner.oidc.flow.started = time.Now().Add(-3 * time.Minute)
	before := f.calls
	serveOwner(t, f.h, expired, 403)
	if f.calls != before {
		t.Fatal("expired callback reached issuer")
	}
	for _, action := range []string{"logout", "expire", "revoke"} {
		w := serveOwner(t, f.h, f.begin(t, false), 303)
		var cookie *http.Cookie
		for _, c := range w.Result().Cookies() {
			if c.Name == f.s.owner.cookieName() {
				cookie = c
			}
		}
		if cookie == nil {
			t.Fatal("missing session cookie")
		}
		switch action {
		case "logout":
			meta := map[string]any{"session_id": f.s.owner.active.id}
			serveOwner(t, f.h, generationRequest("POST", "/api/auth/logout", "", cookie, meta), 200)
		case "expire":
			f.s.owner.active.federated.expires = time.Now().Add(-time.Second)
		case "revoke":
			if err := os.Remove(f.s.owner.oidc.provider.file); err != nil {
				t.Fatal(err)
			}
		}
		serveOwner(t, f.h, ownerRequest("GET", "/api/auth/session", "", cookie), 401)
	}
}
