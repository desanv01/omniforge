package server

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Disposable, loopback-only fixture. No issuer discovery, JWKS URL, external
// transport, client secret, refresh grant, or configurable return location.
const (
	oidcIssuer   = "http://127.0.0.1:8837/realms/omniforge-workbench"
	oidcClientID = "omniforge-workbench"
	oidcEndpoint = oidcIssuer + "/protocol/openid-connect/"
	oidcBase     = "/api/auth/oidc/"
	oidcCallback = oidcBase + "callback"
)

type oidcProvider struct {
	file, host, workspace, kid string
	pin                        [32]byte
	key                        *rsa.PublicKey
	client                     *http.Client
}

// All security decisions use top-level members. Reject duplicate and
// case-aliased members before handing data to Go's case-insensitive decoder.
func oidcObject(body []byte, target any) bool {
	d := json.NewDecoder(bytes.NewReader(body))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		key, ok := t.(string)
		var value json.RawMessage
		if err != nil || !ok || key != strings.ToLower(key) || seen[key] || d.Decode(&value) != nil {
			return false
		}
		seen[key] = true
	}
	return json.Unmarshal(body, target) == nil
}

func loadWorkbenchOIDC(profile string, pair *corePairing) workbenchOIDC {
	if os.Getenv("OMNIFORGE_WORKBENCH_OIDC") != "1" || os.Getenv("OMNIFORGE_WORKBENCH") != "1" || !pair.current(profile) {
		return workbenchOIDC{}
	}
	file := filepath.Join(filepath.Dir(profile), "oidc.json")
	body := pairingBytes(file)
	var c struct {
		Issuer    string `json:"issuer"`
		Client    string `json:"client_id"`
		Callback  string `json:"callback"`
		Principal string `json:"principal_id"`
		Workspace string `json:"workspace_id"`
		Verified  bool   `json:"backup_verified"`
		Kid       string `json:"kid"`
		N         string `json:"n"`
		E         string `json:"e"`
	}
	if !oidcObject(body, &c) || !c.Verified || c.Client != oidcClientID || c.Issuer != oidcIssuer ||
		c.Principal != pair.principal || !canonicalID(c.Workspace) || c.Workspace == c.Principal ||
		c.Kid == "" || len(c.Kid) > 128 || c.E != "AQAB" {
		return workbenchOIDC{}
	}
	callback, err := url.Parse(c.Callback)
	if err != nil || callback.Hostname() != "127.0.0.1" || c.Callback != "http://127.0.0.1:"+callback.Port()+oidcCallback {
		return workbenchOIDC{}
	}
	port, err := strconv.ParseUint(callback.Port(), 10, 16)
	if err != nil || port < 1024 || port == 8837 || strconv.Itoa(int(port)) != callback.Port() {
		return workbenchOIDC{}
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(c.N)
	if err != nil || len(raw) < 256 || len(raw) > 512 || raw[0] < 128 || raw[len(raw)-1]&1 == 0 ||
		base64.RawURLEncoding.EncodeToString(raw) != c.N {
		return workbenchOIDC{}
	}
	p := &oidcProvider{
		file: file, host: callback.Host, workspace: c.Workspace, kid: c.Kid, pin: sha256.Sum256(body),
		key: &rsa.PublicKey{N: new(big.Int).SetBytes(raw), E: 65537},
		client: &http.Client{
			Timeout:       3 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 16384,
				DialContext: (&net.Dialer{Timeout: time.Second}).DialContext},
		},
	}
	return workbenchOIDC{provider: p}
}

func (p *oidcProvider) current() bool {
	return p != nil && p.pin == sha256.Sum256(pairingBytes(p.file))
}

func (p *oidcProvider) redirect() string { return "http://" + p.host + oidcCallback }

func (p *oidcProvider) authorization(t *oidcFlow) string {
	challenge := sha256.Sum256([]byte(t.verifier))
	q := url.Values{
		"client_id": {oidcClientID}, "scope": {"openid"}, "prompt": {"login"},
		"redirect_uri": {p.redirect()}, "response_type": {"code"}, "response_mode": {"query"},
		"state": {t.state}, "nonce": {t.nonce}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])},
	}
	return oidcEndpoint + "auth?" + q.Encode()
}

func (p *oidcProvider) read(req *http.Request, dest any) bool {
	if !p.current() {
		return false
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	typ, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || typ != "application/json" || resp.StatusCode != 200 || resp.Header.Get("Content-Encoding") != "" {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32769))
	return err == nil && len(body) <= 32768 && oidcObject(body, dest) && p.current()
}

type oidcClaims struct {
	jwt.RegisteredClaims
	Nonce      string `json:"nonce"`
	Party      string `json:"azp"`
	Workspace  string `json:"workbench_workspace"`
	Type       string `json:"typ"`
	AccessHash string `json:"at_hash"`
}

func (p *oidcProvider) verifyID(id, access string, flow *oidcFlow) *oidcClaims {
	if len(id) > 16384 || strings.Count(id, ".") != 2 {
		return nil
	}
	for _, part := range strings.Split(id, ".")[:2] {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(part)
		if err != nil || !oidcObject(raw, new(map[string]json.RawMessage)) {
			return nil
		}
	}
	c := &oidcClaims{}
	token, err := jwt.ParseWithClaims(id, c, func(t *jwt.Token) (any, error) {
		if len(t.Header) != 3 || t.Header["typ"] != "JWT" || t.Header["kid"] != p.kid || t.Method != jwt.SigningMethodRS256 {
			return nil, jwt.ErrTokenUnverifiable
		}
		return p.key, nil
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithStrictDecoding(), jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(), jwt.WithAudience(oidcClientID), jwt.WithIssuer(oidcIssuer))
	if err != nil || !token.Valid || c.Type != "ID" || c.IssuedAt == nil || c.ExpiresAt == nil ||
		c.IssuedAt.Unix() < flow.started.Unix()-2 || !c.ExpiresAt.After(c.IssuedAt.Time) ||
		c.ExpiresAt.Sub(c.IssuedAt.Time) > 5*time.Minute || len(c.Audience) != 1 ||
		c.Party != oidcClientID || c.Workspace != p.workspace || c.Nonce != flow.nonce || !canonicalID(c.Subject) {
		return nil
	}
	h := sha256.Sum256([]byte(access))
	if c.AccessHash != "" && c.AccessHash != base64.RawURLEncoding.EncodeToString(h[:16]) {
		return nil
	}
	return c
}

func (p *oidcProvider) exchange(ctx context.Context, flow *oidcFlow, code string) *workbenchOIDCSession {
	form := url.Values{
		"client_id": {oidcClientID}, "redirect_uri": {p.redirect()}, "grant_type": {"authorization_code"},
		"code_verifier": {flow.verifier}, "code": {code},
	}
	req, err := http.NewRequestWithContext(ctx, "POST", oidcEndpoint+"token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var result struct {
		ID       string `json:"id_token"`
		Access   string `json:"access_token"`
		Type     string `json:"token_type"`
		Lifetime int    `json:"expires_in"`
	}
	if !p.read(req, &result) || !strings.EqualFold(result.Type, "Bearer") || result.Lifetime < 1 ||
		result.Lifetime > 300 || result.Access == "" || len(result.Access) > 16384 {
		return nil
	}
	claims := p.verifyID(result.ID, result.Access, flow)
	if claims == nil {
		return nil
	}
	expires := claims.ExpiresAt.Time
	if limit := time.Now().Add(time.Duration(result.Lifetime) * time.Second); limit.Before(expires) {
		expires = limit
	}
	session := &workbenchOIDCSession{access: result.Access, subject: claims.Subject, expires: expires}
	if !p.active(ctx, session) {
		return nil
	}
	return session
}

func (p *oidcProvider) active(ctx context.Context, fed *workbenchOIDCSession) bool {
	if p == nil || !time.Now().Before(fed.expires) {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, "GET", oidcEndpoint+"userinfo", nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+fed.access)
	var info struct {
		Subject   string `json:"sub"`
		Workspace string `json:"workbench_workspace"`
	}
	return p.read(req, &info) && info.Subject == fed.subject && info.Workspace == p.workspace && time.Now().Before(fed.expires)
}
