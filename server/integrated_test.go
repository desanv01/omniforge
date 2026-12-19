package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/desanv01/omniforge/db"
	_ "modernc.org/sqlite"
)

const (
	testOwnerOrigin = "http://127.0.0.1:54500"
	testPairID      = "8bf4c67b-47db-4b3a-821c-dd323d2b3c04"
	testPairToken   = "synthetic-pairing-credential-only-in-test"
	testSetup       = "synthetic-owner-setup-one-time-code"
	testPassword    = "{\"password\":\"test-local-only\"}"
	testLogin       = "{\"username\":\"OmniForge\",\"password\":\"test-local-only\"}"
)

// Use a disposable, in-memory settings table. No installed profile is opened.
func integratedTestServer(t *testing.T, profile string) *Server {
	t.Helper()
	t.Setenv("OMNIFORGE_SETUP_SHA256", fmt.Sprintf("%x", sha256.Sum256([]byte(testSetup))))
	d, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	d.SetMaxOpenConns(1)
	t.Cleanup(func() { d.Close() })
	if _, err := d.Exec("CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT, updated_at TIMESTAMP)"); err != nil {
		t.Fatal(err)
	}
	return &Server{ctx: t.Context(), m: &Manager{pg: &db.DB{DB: d}}, jwtKey: []byte(strings.Repeat("k", 32)), owner: newOwnerSessions(profile)}
}

func ownerRequest(method, path, body string, cookie *http.Cookie) *http.Request {
	r := httptest.NewRequest(method, testOwnerOrigin+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:45678"
	r.Header.Set("Origin", testOwnerOrigin)
	r.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	return r
}

func generationRequest(method, path, body string, cookie *http.Cookie, meta map[string]any) *http.Request {
	r := ownerRequest(method, path, body, cookie)
	r.Header.Set("X-OmniForge-Session", meta["session_id"].(string))
	return r
}

func serveOwner(t *testing.T, h http.Handler, r *http.Request, status int) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s %s got %d, expected %d", r.Method, r.URL.Path, w.Code, status)
	}
	if w.Header().Get("Cache-Control") != "private, no-store" || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("missing private response policy")
	}
	return w
}

func signOwner(t *testing.T, h http.Handler, initialize bool) (*http.Cookie, map[string]any) {
	t.Helper()
	path, body := "/api/auth/login", testLogin
	if initialize {
		path, body = "/api/auth/init", testPassword
	}
	request := ownerRequest("POST", path, body, nil)
	if initialize {
		request.Header.Set("X-OmniForge-Setup", testSetup)
	}
	w := serveOwner(t, h, request, 200)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != ownerCookie || !cookies[0].HttpOnly || cookies[0].Path != "/api" ||
		cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Domain != "" || !cookies[0].Expires.IsZero() {
		t.Fatal("expected a single host-only HttpOnly session cookie")
	}
	var meta map[string]any
	if json.Unmarshal(w.Body.Bytes(), &meta) != nil || len(meta) != 5 || meta["authenticated"] != true ||
		meta["session_id"] == nil || meta["owner_scope"] == nil || meta["expires_at"] == nil ||
		strings.Contains(w.Body.String(), cookies[0].Value) || strings.Contains(w.Body.String(), testPairToken) {
		t.Fatal("expected credential-free generation and owner metadata")
	}
	return cookies[0], meta
}

func TestIntegratedSetupAndTransport(t *testing.T) {
	req := ownerRequest("POST", "/api/auth/init", testPassword, nil)
	req.Header.Set("X-OmniForge-Setup", testSetup)
	for _, malformed := range []string{"", "wrong", strings.ToUpper(fmt.Sprintf("%x", sha256.Sum256([]byte(testSetup))))} {
		t.Setenv("OMNIFORGE_SETUP_SHA256", malformed)
		if newOwnerSessions("").acceptsSetup(req) {
			t.Fatal("invalid launch digest accepted")
		}
	}
	secure := httptest.NewRequest("GET", "https://127.0.0.1:54500/api/auth/session", nil)
	secure.RemoteAddr = "127.0.0.1:45678"
	if !localOwnerRequest(secure) || !ownerSessionCookie(secure, "test").Secure {
		t.Fatal("HTTPS cookie or verified origin missing")
	}
}

func TestIntegratedOwnerSession(t *testing.T) {
	s := integratedTestServer(t, "")
	h := s.Handler()
	status := serveOwner(t, h, ownerRequest("GET", "/api/auth/status", "", nil), 200)
	if !strings.Contains(status.Body.String(), "\"integrated\":true") {
		t.Fatal("missing integration status")
	}
	serveOwner(t, h, ownerRequest("POST", "/api/auth/init", testPassword, nil), 403)
	attempt := ownerRequest("POST", "/api/auth/init", testPassword, nil)
	attempt.Header.Set("X-OmniForge-Setup", "wrong")
	serveOwner(t, h, attempt, 403)
	attempt.Header.Add("X-OmniForge-Setup", testSetup)
	serveOwner(t, h, attempt, 403)
	first, one := signOwner(t, h, true)
	if s.owner.setupHash != nil {
		t.Fatal("setup hash retained after enrollment")
	}
	if one["paired"] != false {
		t.Fatal("missing pairing promoted")
	}
	serveOwner(t, h, ownerRequest("POST", "/api/auth/init", testPassword, nil), 403)
	serveOwner(t, h, ownerRequest("POST", "/api/auth/login", strings.Replace(testLogin, "test-local-only", "wrong", 1), nil), 401)
	serveOwner(t, h, generationRequest("GET", "/api/v1/cases", "", first, one), 503)
	serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", first), 200)
	oldCtx := s.owner.active.ctx
	next, two := signOwner(t, h, false)
	if oldCtx.Err() == nil || one["session_id"] == two["session_id"] || one["owner_scope"] != two["owner_scope"] ||
		next.Value == first.Value {
		t.Fatal("session rotation failed")
	}
	serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", first), 401)
	serveOwner(t, h, ownerRequest("POST", "/api/auth/change-password",
		"{\"old_password\":\"test-local-only\",\"new_password\":\"after-change\"}", next), 200)
	serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", next), 401)
	serveOwner(t, h, ownerRequest("POST", "/api/auth/login", testLogin, nil), 401)
	newLogin := strings.Replace(testLogin, "test-local-only", "after-change", 1)
	replacement := serveOwner(t, h, ownerRequest("POST", "/api/auth/login", newLogin, nil), 200).Result().Cookies()[0]
	logout := serveOwner(t, h, ownerRequest("POST", "/api/auth/logout", "", replacement), 200)
	if logout.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatal("cookie not cleared")
	}
	serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", replacement), 401)
}

func TestIntegratedTabGeneration(t *testing.T) {
	s := integratedTestServer(t, "")
	h := s.Handler()
	_, old := signOwner(t, h, true)
	cookie, current := signOwner(t, h, false)
	for _, route := range []string{"/api/v1/cases", "/api/v1/system/health", "/api/v1/cases/restore",
		"/api/defensive/cases", "/api/defensive/cases/1/export"} {
		r := generationRequest("GET", route, "", cookie, old)
		serveOwner(t, h, r, 401)
		r.Header.Add("X-OmniForge-Session", current["session_id"].(string))
		serveOwner(t, h, r, 401)
	}
	serveOwner(t, h, ownerRequest("GET", "/api/v1/cases", "", cookie), 401)
	serveOwner(t, h, generationRequest("POST", "/api/v1/cases", "{}", cookie, old), 401)
	serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", cookie), 200)
	serveOwner(t, h, generationRequest("GET", "/api/v1/cases", "", cookie, current), 503)
	// Historical screens may omit the header, but an integrated reader
	// supplying it must match the same current generation.
	legacy := s.integratedHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(204)
	}), http.NotFoundHandler())
	serveOwner(t, legacy, ownerRequest("GET", "/api/defensive/cases", "", cookie), 204)
	serveOwner(t, legacy, generationRequest("GET", "/api/defensive/cases", "", cookie, current), 204)
}

func TestIntegratedOriginAndRevocation(t *testing.T) {
	s := integratedTestServer(t, "")
	h := s.Handler()
	c, _ := signOwner(t, h, true)
	for _, origin := range []string{"", "null", "http://127.0.0.1:54501", "http://127.0.0.1:54500.bad"} {
		r := ownerRequest("POST", "/api/auth/logout", "", c)
		if origin == "" {
			r.Header.Del("Origin")
		} else {
			r.Header.Set("Origin", origin)
		}
		serveOwner(t, h, r, 403)
	}
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Host = "foreign.example:54500" },
		func(r *http.Request) { r.RemoteAddr = "192.0.2.1:50000" },
		func(r *http.Request) { r.Header.Add("Origin", testOwnerOrigin) },
		func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
		func(r *http.Request) { r.Header.Set("X-OmniForge-Principal", testPairID) },
	} {
		r := ownerRequest("GET", "/api/auth/session", "", c)
		mutate(r)
		serveOwner(t, h, r, 403)
	}
	jwt, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	bearer := ownerRequest("GET", "/api/v1/cases", "", nil)
	bearer.Header.Set("Authorization", "Bearer "+jwt)
	serveOwner(t, h, bearer, 403)
	serveOwner(t, h, ownerRequest("GET", "/api/v1/cases?token="+jwt, "", nil), 403)
	serveOwner(t, h, ownerRequest("GET", "/api/v1/cases", "", &http.Cookie{Name: "artex_token", Value: jwt}), 401)
	serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", c), 200)
	s.owner.active.expires = time.Now().Add(-time.Minute)
	serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", c), 401)
	c, _ = signOwner(t, h, false)
	s.owner = newOwnerSessions("")
	serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", c), 401)
	c, _ = signOwner(t, h, false)
	if _, err := s.m.pg.Exec("DELETE FROM settings"); err != nil {
		t.Fatal(err)
	}
	serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", c), 401)
}

func testPairing(t *testing.T, target, pin string) string {
	t.Helper()
	data, err := json.Marshal(map[string]string{"base_url": target, "token": testPairToken, "principal_id": testPairID, "tls_sha256": pin})
	if err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(t.TempDir(), "test-pair.json")
	if err := os.WriteFile(profile, data, 0600); err != nil {
		t.Fatal(err)
	}
	return profile
}

func TestIntegratedCoreProxy(t *testing.T) {
	var calls atomic.Int32
	core := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+testPairToken || r.Header.Get("X-OmniForge-Principal") != testPairID ||
			r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" || r.Header.Get("X-Forwarded-For") != "" ||
			r.Header.Get("X-OmniForge-Session") != "" {
			t.Error("unexpected core identity or forwarding metadata")
		}
		w.Header().Set("Set-Cookie", "forbidden=value")
		w.Header().Set("X-Request-ID", "test-core-request")
		switch r.URL.Path {
		case "/api/v1/cases/" + testPairID + "/report.md", "/api/v1/cases/" + testPairID + "/package":
			if r.URL.RawQuery != "expected_revision=5" {
				t.Error("wrong case revision at export")
			}
			w.WriteHeader(http.StatusOK)
		case "/api/v1/artifacts/" + testPairID + "/ranges":
			if r.URL.Query().Get("start_byte") != "1" || r.URL.Query().Get("end_byte") != "3" {
				t.Error("wrong byte range")
			}
			w.Header().Set("X-Artifact-SHA256", strings.Repeat("1", 64))
			w.Header().Set("X-Start-Byte", "1")
			w.Header().Set("X-End-Byte", "3")
			w.Header().Set("X-Total-Bytes", "4")
			w.Write([]byte{0, 255})
		case "/api/v1/cases/" + testPairID + "/artifacts":
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != "test-data" || r.Header.Get("Idempotency-Key") != "one" ||
				r.Header.Get("Content-Type") != "multipart/form-data; boundary=test" {
				t.Error("upload metadata or body changed")
			}
			w.WriteHeader(202)
		case "/api/v1/cases/restore":
			if r.Header.Get("X-OmniForge-Package-SHA256") != strings.Repeat("0", 64) {
				t.Error("missing package pin")
			}
			w.WriteHeader(201)
		case "/api/v1/capabilities":
			http.Redirect(w, r, "/api/v1/cases", 302)
		case "/api/v1/cases":
			w.WriteHeader(403)
			io.WriteString(w, "{\"code\":\"grant_required\"}")
		case "/api/v1/cases/" + testPairID:
			w.WriteHeader(403)
			io.WriteString(w, "{\"code\":\"pairing_mismatch\"}")
		default:
			t.Error("unexpected upstream path")
		}
	}))
	defer core.Close()
	pin := fmt.Sprintf("%x", sha256.Sum256(core.Certificate().Raw))
	profile := testPairing(t, core.URL, pin)
	s := integratedTestServer(t, profile)
	h := s.Handler()
	c, meta := signOwner(t, h, true)
	if meta["paired"] != true {
		t.Fatal("test pairing was not admitted")
	}
	for _, p := range []string{"/api/v1/system/other", "/api/v1/cases/bad", "/api/v1/cases/" + testPairID + "/runs",
		"/api/v1/cases?target=http://example.invalid", "/api/v1/cases?limit=2&limit=5", "/api/v1/cases%2f" + testPairID} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, generationRequest("GET", p, "", c, meta))
		if w.Code < 400 || w.Code == 401 {
			t.Errorf("accepted invalid path %s", p)
		}
	}
	serveOwner(t, h, generationRequest("DELETE", "/api/v1/cases/"+testPairID, "", c, meta), 405)
	serveOwner(t, h, ownerRequest("GET", "/api/v1/cases", "", nil), 401)
	serveOwner(t, h, ownerRequest("POST", "/api/v1/cases", "{}", c), 401)
	if calls.Load() != 0 {
		t.Fatal("unexpected dispatch")
	}
	for _, suffix := range []string{"report.md", "package"} {
		endpoint := "/api/v1/cases/" + testPairID + "/" + suffix + "?expected_revision=5"
		serveOwner(t, h, generationRequest("GET", endpoint, "", c, meta), 200)
		serveOwner(t, h, generationRequest("GET", endpoint+"&expected_revision=2", "", c, meta), 422)
	}
	r := generationRequest("GET", "/api/v1/artifacts/"+testPairID+"/ranges?start_byte=1&end_byte=3", "", c, meta)
	r.Header.Set("X-Forwarded-For", "invalid")
	w := serveOwner(t, h, r, 200)
	if w.Body.String() != "\x00\xff" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-Request-ID") != "test-core-request" ||
		w.Header().Get("X-Start-Byte") != "1" || w.Header().Get("X-End-Byte") != "3" ||
		w.Header().Get("X-Total-Bytes") != "4" || w.Header().Get("X-Artifact-SHA256") != strings.Repeat("1", 64) {
		t.Fatal("range/headers changed")
	}
	r = generationRequest("POST", "/api/v1/cases/"+testPairID+"/artifacts?expected_revision=1", "test-data", c, meta)
	r.Header.Set("Content-Type", "multipart/form-data; boundary=test")
	r.Header.Set("Idempotency-Key", "one")
	serveOwner(t, h, r, 202)
	r = generationRequest("POST", "/api/v1/cases/restore", "{}", c, meta)
	r.Header.Set("X-OmniForge-Package-SHA256", strings.Repeat("0", 64))
	serveOwner(t, h, r, 201)
	serveOwner(t, h, generationRequest("GET", "/api/v1/capabilities", "", c, meta), 502)
	serveOwner(t, h, generationRequest("GET", "/api/v1/cases", "", c, meta), 403)
	serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", c), 200)
	serveOwner(t, h, generationRequest("GET", "/api/v1/cases/"+testPairID, "", c, meta), 403)
	serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", c), 401)
	if calls.Load() != 8 {
		t.Fatal("redirect or retry occurred")
	}
	c, meta = signOwner(t, h, false)
	if err := os.WriteFile(profile, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	serveOwner(t, h, generationRequest("GET", "/api/v1/cases", "", c, meta), 401)
	if calls.Load() != 8 {
		t.Fatal("changed pairing reached core")
	}
}

func TestIntegratedPairingPin(t *testing.T) {
	var calls atomic.Int32
	core := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer core.Close()
	pin := strings.Repeat("0", 64)
	for _, target := range []string{"http://127.0.0.1:5555", "https://localhost:5555", "https://127.0.0.1:5555/",
		"https://127.0.0.1:5555#", "https://user@127.0.0.1:5555", "https://127.0.0.1:5555?url=other"} {
		if loadCorePairing(testPairing(t, target, pin)) != nil {
			t.Fatal("invalid destination admitted")
		}
	}
	s := integratedTestServer(t, testPairing(t, core.URL, pin))
	h := s.Handler()
	c, meta := signOwner(t, h, true)
	w := serveOwner(t, h, generationRequest("GET", "/api/v1/cases", "", c, meta), 503)
	if calls.Load() != 0 || strings.Contains(w.Body.String(), testPairToken) {
		t.Fatal("credential sent to a replacement listener")
	}
	serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", c), 200)
}

func TestIntegratedLogoutCancelsStream(t *testing.T) {
	s := integratedTestServer(t, "")
	h := s.Handler()
	c, _ := signOwner(t, h, true)
	started := make(chan struct{})
	done := make(chan error, 1)
	handler := s.integratedHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		done <- r.Context().Err()
	}), http.NotFoundHandler())
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go handler.ServeHTTP(httptest.NewRecorder(), ownerRequest("GET", "/api/logs/stream", "", c).WithContext(ctx))
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("stream did not start")
	}
	serveOwner(t, h, ownerRequest("POST", "/api/auth/logout", "", c), 200)
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("stream was not canceled")
	}
}
