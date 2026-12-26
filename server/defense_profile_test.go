package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/desanv01/omniforge/agent"
)

const (
	defenseRoot = "/api/v1/cases/" + testPairID + "/defense/"
	comparison  = "e0dd3917-1cd9-489d-9545-deb53d7adc54"
)

type defenseTransport func(*http.Request) (*http.Response, error)

func (fn defenseTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func defenseFixture(t *testing.T) *Server {
	t.Helper()
	return offlineFixture(t, false)
}

func offlineFixture(t *testing.T, review bool) *Server {
	t.Helper()
	t.Setenv("OMNIFORGE_DEFENSE", "1")
	for _, key := range []string{"OMNIFORGE_INVESTIGATIONS", "OMNIFORGE_DEFENSE_HISTORY_ONLY", "OMNIFORGE_REVIEW", "OMNIFORGE_WORKBENCH"} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	if review {
		t.Setenv("OMNIFORGE_REVIEW", "1")
	}
	file := testPairing(t, "https://127.0.0.1:54300", strings.Repeat("1", 64))
	t.Setenv("OMNIFORGE_CORE_PAIRING_FILE", file)
	s := integratedTestServer(t, file)
	s.owner.pair.client.Transport = defenseTransport(func(r *http.Request) (*http.Response, error) {
		t.Fatal("unexpected dispatch")
		return nil, nil
	})
	return s
}

func defenseSignIn(t *testing.T, h http.Handler) (*http.Cookie, map[string]any) {
	t.Helper()
	return offlineSignIn(t, h, "omniforge_defense_session")
}

func offlineSignIn(t *testing.T, h http.Handler, cookieName string) (*http.Cookie, map[string]any) {
	t.Helper()
	r := ownerRequest("POST", "/api/auth/init", testPassword, nil)
	r.Header.Set("X-OmniForge-Setup", testSetup)
	w := serveOwner(t, h, r, 200)
	cookies := w.Result().Cookies()
	var meta map[string]any
	if len(cookies) != 1 || cookies[0].Name != cookieName || !cookies[0].HttpOnly ||
		cookies[0].Path != "/api" || cookies[0].SameSite != http.SameSiteStrictMode ||
		json.Unmarshal(w.Body.Bytes(), &meta) != nil || meta["paired"] != true {
		t.Fatal("invalid offline session")
	}
	return cookies[0], meta
}

func TestDefenseExclusiveLaunch(t *testing.T) {
	s := defenseFixture(t)
	t.Setenv("ARTEX_PG_DSN", "postgresql://synthetic@127.0.0.1:54100/test?sslmode=disable")
	if !ValidDefenseLaunch("127.0.0.1:8807", "") {
		t.Fatal("paired loopback launch refused")
	}
	for _, addr := range []string{":8807", "localhost:8807", "127.0.0.1:0", "127.0.0.1:08807", "[::1]:8807"} {
		if ValidDefenseLaunch(addr, "") {
			t.Errorf("unexpected address admitted: %s", addr)
		}
	}
	if ValidDefenseLaunch("127.0.0.1:8807", "127.0.0.1:8788") {
		t.Fatal("legacy proxy allowed")
	}
	t.Setenv("ARTEX_PG_DSN", "postgresql://synthetic@127.0.0.1:54100/test?sslmode=disable&host=example.invalid")
	if ValidDefenseLaunch("127.0.0.1:8807", "") {
		t.Fatal("database override allowed")
	}
	if _, err := (agent.Config{Model: "synthetic"}).NewProvider(); err == nil {
		t.Fatal("legacy provider enabled")
	}
	dir := t.TempDir()
	empty := New(t.Context(), s.m, dir, dir, dir)
	if empty.llmHealth != nil || empty.archiveWake != nil || empty.owner == nil || !empty.owner.defense {
		t.Fatal("legacy runtime initialized")
	}
	serveOwner(t, empty.Handler(), ownerRequest("GET", "/api/health", "", nil), 200)
	serveOwner(t, (&Server{}).Handler(), ownerRequest("GET", "/api/health", "", nil), 503)
	t.Setenv("OMNIFORGE_INVESTIGATIONS", "1")
	if ValidDefenseLaunch("127.0.0.1:8807", "") {
		t.Fatal("mixed launch allowed")
	}
	serveOwner(t, s.Handler(), ownerRequest("GET", "/api/health", "", nil), 503)
	t.Setenv("OMNIFORGE_DEFENSE", "yes")
	serveOwner(t, s.Handler(), ownerRequest("GET", "/api/health", "", nil), 503)
}

func TestDefenseHistoryOnly(t *testing.T) {
	paired := defenseFixture(t)
	file := filepath.Join(t.TempDir(), "absent.json")
	s := integratedTestServer(t, file)
	serveOwner(t, s.Handler(), ownerRequest("GET", "/api/health", "", nil), 503)
	t.Setenv("OMNIFORGE_DEFENSE_HISTORY_ONLY", "1")
	serveOwner(t, paired.Handler(), ownerRequest("GET", "/api/health", "", nil), 503)
	h := s.Handler()
	r := ownerRequest("POST", "/api/auth/init", testPassword, nil)
	r.Header.Set("X-OmniForge-Setup", testSetup)
	w := serveOwner(t, h, r, 200)
	var meta map[string]any
	if json.Unmarshal(w.Body.Bytes(), &meta) != nil || meta["paired"] != false {
		t.Fatal("unexpected pairing in recovery")
	}
	cookie := w.Result().Cookies()[0]
	serveOwner(t, h, generationRequest("GET", defenseRoot+"overview", "", cookie, meta), 503)
	serveOwner(t, h, generationRequest("GET", "/api/closed-loop/range/status", "", cookie, meta), 404)
	serveOwner(t, h, generationRequest("POST", "/api/purple/sources/1/test", "", cookie, meta), 404)
	serveOwner(t, h, generationRequest("POST", "/api/v1/ai/previews", "", cookie, meta), 404)
	serveOwner(t, h, generationRequest("GET", "/api/closed-loop/iterations?limit=0", "", cookie, meta), 400)
}

func TestDefensePairedBridge(t *testing.T) {
	s := defenseFixture(t)
	h := s.Handler()
	serveOwner(t, h, ownerRequest("GET", "/api/health", "", nil), 200)
	if w := serveOwner(t, h, ownerRequest("GET", "/api/auth/status", "", nil), 200); !strings.Contains(w.Body.String(), "\"defense\":true") {
		t.Fatal("missing shell profile")
	}
	serveOwner(t, h, ownerRequest("GET", defenseRoot+"overview", "", nil), 401)
	cookie, meta := defenseSignIn(t, h)
	serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", cookie), 200)
	older := *cookie
	older.Name = ownerCookie
	serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", &older), 401)
	binding := sessionBinding(s.owner.active)
	var calls []string
	s.owner.pair.client.Transport = defenseTransport(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("X-OmniForge-Owner-Binding") != binding || r.Header.Get("X-OmniForge-Principal") != testPairID ||
			r.Header.Get("Authorization") != "Bearer "+testPairToken || r.Header.Get("Cookie") != "" ||
			r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-OmniForge-Session") != "" ||
			r.URL.Host != "127.0.0.1:54300" || r.URL.Scheme != "https" {
			t.Fatal("incorrect pairing or forwarded caller headers")
		}
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		return &http.Response{StatusCode: 200, ContentLength: 2, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	for _, route := range []string{
		"GET " + defenseRoot + "overview", "GET " + defenseRoot + "comparisons/" + comparison,
		"POST " + defenseRoot + "comparisons", "POST " + defenseRoot + "comparisons/" + comparison + "/decisions",
		"POST " + defenseRoot + "comparisons/" + comparison + "/rerun", "POST " + defenseRoot + "selections/preview",
		"GET " + defenseRoot + "reports/" + comparison + ".md",
		"GET " + defenseRoot + "operation-pages/82", "GET " + defenseRoot + "operations/" + comparison + "/result",
		"GET " + defenseRoot + "library/" + comparison + "/versions/2", "POST " + defenseRoot + "analyses/preview",
		"POST " + defenseRoot + "analyses/unknowns",
		"POST " + defenseRoot + "advisories/review", "POST " + defenseRoot + "scenarios/" + comparison + "/reviews",
		"POST " + defenseRoot + "analyses/check-aggregate", "POST " + defenseRoot + "analyses/check-sigma",
		"GET " + defenseRoot + "windows", "GET " + defenseRoot + "windows/" + comparison,
		"POST " + defenseRoot + "windows", "POST " + defenseRoot + "windows/compare",
		"GET " + defenseRoot + "sources/activity", "POST " + defenseRoot + "library/exclusions",
		"POST " + defenseRoot + "sources/preview", "POST " + defenseRoot + "sources/" + comparison + "/approve",
		"GET " + defenseRoot + "sources/" + comparison, "GET " + defenseRoot + "sources/" + comparison + "/result",
		"POST " + defenseRoot + "sources/" + comparison + "/control", "POST " + defenseRoot + "case-report",
		"POST /api/v1/cases/restore/preview", "POST /api/v1/cases/restore",
		"POST /api/v1/cases/" + testPairID + "/artifacts?expected_revision=1",
		"GET /api/v1/cases/" + testPairID + "/package?expected_revision=1",
		"GET /api/v1/cases/" + testPairID + "/recovery-review?expected_revision=1",
		"GET /api/v1/cases/" + testPairID + "/recovery-package?expected_revision=1",
	} {
		method, path, _ := strings.Cut(route, " ")
		r := generationRequest(method, path, "", cookie, meta)
		r.Header.Set("X-OmniForge-Owner-Binding", strings.Repeat("f", 64))
		r.Header.Set("X-Forwarded-For", "192.0.2.1")
		r.AddCookie(&older)
		serveOwner(t, h, r, 200)
		if len(calls) != 1 || calls[0] != route {
			t.Fatalf("misrouted %s", route)
		}
		calls = nil
	}
	nonce := strings.Repeat("7", 64)
	check := ownerRequest("GET", "/api/internal/owner-check", "", nil)
	check.Header.Del("Origin")
	check.Header.Set("X-Nonce", nonce)
	check.Header.Set("X-Binding", binding)
	serveOwner(t, h, check, 403)
	check.Header.Set("X-Proof", ownerProof(testPairToken, "ask", binding, nonce))
	if w := serveOwner(t, h, check, 200); w.Body.String() != ownerProof(testPairToken, "alive", binding, nonce) {
		t.Fatal("missing owner proof")
	}
	check.Header.Add("X-Nonce", nonce)
	serveOwner(t, h, check, 403)
	check.Header.Set("X-Nonce", nonce)
	w := serveOwner(t, h, ownerRequest("POST", "/api/auth/logout", "", cookie), 200)
	if c := w.Result().Cookies()[0]; c.Name != cookie.Name || c.MaxAge >= 0 {
		t.Fatal("logout did not retire defense cookie")
	}
	serveOwner(t, h, check, 403)
	serveOwner(t, h, generationRequest("GET", defenseRoot+"overview", "", cookie, meta), 401)
}

func TestDefenseRefusesAmbiguousAndActiveRoutes(t *testing.T) {
	s := defenseFixture(t)
	h := s.Handler()
	cookie, meta := defenseSignIn(t, h)
	for _, test := range []struct {
		method, path string
		status       int
	}{
		{"GET", defenseRoot + "overview?limit=1", 422},
		{"GET", defenseRoot + "operation-pages/0", 422},
		{"GET", defenseRoot + "operation-pages/02", 422},
		{"GET", defenseRoot + "operation-pages/83", 422},
		{"GET", defenseRoot + "library/" + comparison + "/versions/257", 422},
		{"GET", defenseRoot + "overview?", 422},
		{"GET", defenseRoot + "%6fverview", 400},
		{"GET", defenseRoot + "../package", 400},
		{"GET", defenseRoot + "comparisons/" + strings.ToUpper(comparison), 422},
		{"GET", defenseRoot + "comparisons/00000000-0000-0000-0000-000000000000", 422},
		{"GET", defenseRoot + "reports/" + comparison + ".md.exe", 422},
		{"GET", defenseRoot + "reports/" + comparison, 422},
		{"GET", "/api/v1/cases/12/defense/overview", 422},
		{"POST", defenseRoot + "overview", 404},
		{"GET", defenseRoot + "comparisons", 404},
		{"HEAD", defenseRoot + "overview", 405},
		{"POST", "/api/v1/ai/previews", 404},
		{"GET", "/api/v1/ai/status", 404},
		{"POST", "/api/internal/splunk", 404},
		{"GET", "/api/closed-loop/range/status", 404},
		{"GET", "/api/update/check", 404},
		{"GET", "/api/llm", 404},
		{"POST", "/api/llm/test", 404},
		{"POST", "/api/purple/sources/1/test", 404},
		{"POST", "/api/defensive/cases", 405},
		{"POST", "/api/defensive/cases/1/runs", 405},
		{"POST", "/api/closed-loop/live-cycles/1/collect", 404},
		{"POST", "/api/exploration/findings/1/retests", 405},
		{"GET", "/api/defensive/cases/01/export", 422},
		{"GET", "/api/defensive/cases/-1/runs", 422},
		{"GET", "/api/defensive/cases/2/runs/9223372036854775808/export", 422},
		{"DELETE", "/api/assets", 405},
	} {
		serveOwner(t, h, generationRequest(test.method, test.path, "", cookie, meta), test.status)
	}
	for _, route := range []string{defenseRoot + "overview", "/api/defensive/cases/2/export", "/api/purple/sources"} {
		serveOwner(t, h, ownerRequest("GET", route, "", cookie), 401)
		r := generationRequest("GET", route, "", cookie, meta)
		r.Header.Set("X-OmniForge-Session", "stale")
		serveOwner(t, h, r, 401)
		r.Header.Set("X-OmniForge-Session", meta["session_id"].(string))
		r.Header.Set("Origin", "http://127.0.0.1:8797")
		serveOwner(t, h, r, 403)
	}
}

func TestDefenseHistoryAndRevocation(t *testing.T) {
	s := defenseFixture(t)
	h := s.Handler()
	cookie, meta := defenseSignIn(t, h)
	if _, err := s.m.pg.Exec("CREATE TABLE closed_loop_iterations (id INT, payload TEXT, created_at TIMESTAMP, tuning_logs TEXT, evaluation_logs TEXT);" +
		"INSERT INTO closed_loop_iterations VALUES (1,'{}',CURRENT_TIMESTAMP,'example tuning','example evaluation')"); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "/export"} {
		r := generationRequest("GET", "/api/closed-loop/iterations/1"+suffix, "", cookie, meta)
		w := serveOwner(t, h, r, 200)
		if strings.Contains(w.Body.String(), "example evaluation") != (suffix != "") {
			t.Fatal("original log exposure mismatch")
		}
	}
	r := generationRequest("GET", "/api/closed-loop/iterations/1/export", "", cookie, meta)
	r = r.WithContext(context.WithValue(r.Context(), ownerSessionKey{}, s.owner.active))
	rec := httptest.NewRecorder()
	w := &historyResponse{ResponseWriter: rec, server: s, request: r}
	w.Header().Set("Content-Disposition", "attachment")
	s.owner.revoke(s.owner.active)
	if _, err := w.Write([]byte("withheld")); err == nil || rec.Code != 401 || rec.Header().Get("Content-Disposition") != "" ||
		strings.Contains(rec.Body.String(), "withheld") {
		t.Fatal("released retired historical response")
	}
}

func TestDefenseCoreReleaseRechecksPassword(t *testing.T) {
	s := defenseFixture(t)
	h := s.Handler()
	cookie, meta := defenseSignIn(t, h)
	s.owner.pair.client.Transport = defenseTransport(func(r *http.Request) (*http.Response, error) {
		if _, err := s.m.pg.Exec("DELETE FROM settings"); err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: 200, ContentLength: 8, Body: io.NopCloser(strings.NewReader("withheld"))}, nil
	})
	w := serveOwner(t, h, generationRequest("GET", defenseRoot+"overview", "", cookie, meta), 401)
	if strings.Contains(w.Body.String(), "withheld") || s.owner.active != nil {
		t.Fatal("retired core response released")
	}
}

func TestDefenseBoundedExchange(t *testing.T) {
	s := defenseFixture(t)
	h := s.Handler()
	cookie, meta := defenseSignIn(t, h)
	post := func(n int) *http.Request {
		r := generationRequest("POST", defenseRoot+"comparisons", strings.Repeat("x", n), cookie, meta)
		r.ContentLength = -1
		r.TransferEncoding = []string{"chunked"}
		return r
	}
	serveOwner(t, h, post(defenseRequestLimit+1), 413)
	var calls int
	s.owner.pair.client.Transport = defenseTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method == "POST" && r.ContentLength != defenseRequestLimit {
			t.Fatal("incorrect forwarded size")
		}
		data := "markdown"
		if calls == 1 {
			data = strings.Repeat("x", defenseResponseLimit+1)
		}
		header := http.Header{}
		header.Set("Content-Disposition", "attachment; filename=report.md")
		header.Set("Content-Type", "text/markdown")
		header.Set("Set-Cookie", "foreign")
		return &http.Response{StatusCode: 200, ContentLength: -1, Header: header, Body: io.NopCloser(strings.NewReader(data))}, nil
	})
	if w := serveOwner(t, h, post(defenseRequestLimit), 502); w.Header().Get("Content-Disposition") != "" {
		t.Fatal("oversized download escaped")
	}
	w := serveOwner(t, h, generationRequest("GET", defenseRoot+"reports/"+comparison+".md", "", cookie, meta), 200)
	if calls != 2 || w.Body.String() != "markdown" || w.Header().Get("Content-Type") != "text/markdown" ||
		w.Header().Get("Content-Disposition") == "" || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("invalid Markdown export")
	}
}
