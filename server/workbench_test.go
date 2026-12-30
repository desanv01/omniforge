package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func workbenchFixture(t *testing.T) *Server {
	t.Helper()
	s := defenseFixture(t)
	file := s.owner.profile
	t.Setenv("OMNIFORGE_WORKBENCH", "1")
	if loadCorePairing(file) != nil {
		t.Fatal("Workbench accepted an earlier pairing")
	}
	data, err := json.Marshal(map[string]string{
		"edition": "workbench", "base_url": "https://127.0.0.1:54300",
		"principal_id": testPairID, "token": testPairToken, "tls_sha256": strings.Repeat("1", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	deny := s.owner.pair.client.Transport
	s.owner = newOwnerSessions(file)
	if s.owner.pair == nil {
		t.Fatal("Workbench pairing refused")
	}
	s.owner.pair.client.Transport = deny
	return s
}

func TestWorkbenchExclusiveLaunch(t *testing.T) {
	s := workbenchFixture(t)
	t.Setenv("ARTEX_PG_DSN", "postgresql://synthetic@127.0.0.1:54100/test?sslmode=disable")
	const addr = "127.0.0.1:8827"
	if !ValidDefenseLaunch(addr, "") || !ValidDefenseLaunch("127.0.0.1:8828", "") || ValidDefenseLaunch(addr, "127.0.0.1:8788") {
		t.Fatal("incorrect listener or proxy policy")
	}
	for _, port := range []string{"8787", "8788", "8797", "8798", "8807", "8808", "8817", "8818", "08827"} {
		if ValidDefenseLaunch("127.0.0.1:"+port, "") {
			t.Fatalf("accepted unexpected port %s", port)
		}
	}
	for _, tc := range []struct{ key, value string }{
		{"OMNIFORGE_WORKBENCH", ""}, {"OMNIFORGE_WORKBENCH", "0"}, {"OMNIFORGE_WORKBENCH", "true"},
		{"OMNIFORGE_INVESTIGATIONS", "1"}, {"OMNIFORGE_DEFENSE_HISTORY_ONLY", "1"},
		{"OMNIFORGE_REVIEW", "1"}, {"OMNIFORGE_REVIEW", ""}, {"OMNIFORGE_DEFENSE", "0"},
	} {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			if ValidDefenseLaunch(addr, "") {
				t.Fatal("malformed Workbench launch admitted")
			}
			serveOwner(t, s.Handler(), ownerRequest("GET", "/api/health", "", nil), 503)
		})
	}
	if err := os.Unsetenv("OMNIFORGE_WORKBENCH"); err != nil {
		t.Fatal(err)
	}
	if loadCorePairing(s.owner.profile) != nil || ValidDefenseLaunch(addr, "") {
		t.Fatal("Defense accepted Workbench pairing")
	}
	t.Setenv("OMNIFORGE_REVIEW", "1")
	if ValidDefenseLaunch(addr, "") {
		t.Fatal("Review accepted Workbench pairing")
	}
	serveOwner(t, s.Handler(), ownerRequest("GET", "/api/health", "", nil), 503)
}

func TestWorkbenchOnlyStatus(t *testing.T) {
	for _, review := range []bool{false, true} {
		s := offlineFixture(t, review)
		h := s.Handler()
		status := serveOwner(t, h, ownerRequest("GET", "/api/auth/status", "", nil), 200)
		if strings.Contains(status.Body.String(), "workbench") {
			t.Fatal("prior edition advertised Workbench")
		}
		cookie, meta := offlineSignIn(t, h, s.owner.cookieName())
		serveOwner(t, h, generationRequest("GET", workbenchStatusPath, "", cookie, meta), 404)
	}
}

func TestWorkbenchNoteReceipt(t *testing.T) {
	s := workbenchFixture(t)
	h := s.Handler()
	cookie, meta := offlineSignIn(t, h, s.owner.cookieName())
	path := "/api/v1/cases/" + testPairID + "/note-receipt"
	serveOwner(t, h, generationRequest("GET", path, "", cookie, meta), 400)
	serveOwner(t, h, generationRequest("GET", path+"?key=x", "", cookie, meta), 422)
	s.owner.pair.client.Transport = defenseTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.RequestURI() != path || r.Header.Get("Idempotency-Key") != "operation" {
			t.Fatal("incorrect receipt dispatch")
		}
		return &http.Response{StatusCode: 200, ContentLength: 2, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	req := generationRequest("GET", path, "", cookie, meta)
	req.Header.Set("Idempotency-Key", "operation")
	serveOwner(t, h, req, 200)
	req.Header.Add("Idempotency-Key", "second")
	serveOwner(t, h, req, 400)
}

func TestWorkbenchPairedStatus(t *testing.T) {
	s := workbenchFixture(t)
	h := s.Handler()
	status := serveOwner(t, h, ownerRequest("GET", "/api/auth/status", "", nil), 200)
	var flags map[string]bool
	if json.Unmarshal(status.Body.Bytes(), &flags) != nil || !flags["integrated"] || !flags["workbench"] || !flags["review"] || !flags["defense"] {
		t.Fatal("missing Workbench capabilities")
	}
	serveOwner(t, h, ownerRequest("GET", workbenchStatusPath, "", nil), 401)
	cookie, meta := offlineSignIn(t, h, s.owner.cookieName())
	for _, name := range []string{ownerCookie, "omniforge_defense_session", "omniforge_review_session"} {
		earlier := *cookie
		earlier.Name = name
		serveOwner(t, h, generationRequest("GET", workbenchStatusPath, "", &earlier, meta), 401)
	}
	serveOwner(t, h, ownerRequest("GET", workbenchStatusPath, "", cookie), 401)
	stale := generationRequest("GET", workbenchStatusPath, "", cookie, meta)
	stale.Header.Set("X-OmniForge-Session", "old")
	serveOwner(t, h, stale, 401)
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"POST", workbenchStatusPath, 404},
		{"HEAD", workbenchStatusPath, 405},
		{"GET", workbenchStatusPath + "?", 422},
		{"GET", workbenchStatusPath + "?limit=1", 422},
		{"GET", "/api/v1/workbench/%73tatus", 400},
		{"GET", "/api/v1/workbench/status/../status", 400},
		{"GET", "/api/v1/workbench/access", 404},
		{"GET", "/api/v1/ai/status", 404},
		{"GET", "/api/update/check", 404},
	} {
		serveOwner(t, h, generationRequest(tc.method, tc.path, "", cookie, meta), tc.status)
	}
	serveOwner(t, h, generationRequest("GET", workbenchStatusPath, "{}", cookie, meta), 400)
	read := generationRequest("GET", workbenchStatusPath, "", cookie, meta)
	read.Header.Set("Idempotency-Key", "invalid")
	serveOwner(t, h, read, 400)
	binding := sessionBinding(s.owner.active)
	for _, path := range []string{"/api/v1/workbench/status", "/api/v1/cases/switch", reviewLinks, defenseRoot + "overview", "/api/v1/cases"} {
		s.owner.pair.client.Transport = defenseTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method != "GET" || r.URL.RequestURI() != path || r.Header.Get("X-OmniForge-Owner-Binding") != binding ||
				r.Header.Get("X-OmniForge-Principal") != testPairID || r.Header.Get("Authorization") != "Bearer "+testPairToken ||
				r.Header.Get("Cookie") != "" || r.Header.Get("X-OmniForge-Session") != "" {
				t.Fatal("incorrect Workbench dispatch")
			}
			return &http.Response{StatusCode: 200, ContentLength: 2, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		})
		r := generationRequest("GET", path, "", cookie, meta)
		r.Header.Set("X-OmniForge-Owner-Binding", "untrusted")
		if w := serveOwner(t, h, r, 200); w.Body.String() != "{}" {
			t.Fatal("missing response")
		}
	}
	if err := os.WriteFile(s.owner.profile, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	serveOwner(t, h, generationRequest("GET", workbenchStatusPath, "", cookie, meta), 401)
	serveOwner(t, h, ownerRequest("POST", "/api/auth/login", testLogin, nil), 503)
}

func TestWorkbenchTimingEnvelope(t *testing.T) {
	s := workbenchFixture(t)
	h := s.Handler()
	cookie, meta := offlineSignIn(t, h, s.owner.cookieName())
	valid := "core;dur=19.00, sql;dur=1.00, history;dur=2.11, history_connect;dur=0.21, " +
		"dispatch;dur=1.23, admission;dur=1.12, owner;dur=1.00, status_queue;dur=0.03, " +
		"health_queue;dur=0.11, history_queue;dur=1.32, health_db;dur=4.53, free_space;dur=0.01, " +
		"proof;dur=0.01, status_projection;dur=1.45, queries;desc=\"5\""
	for _, tc := range []struct {
		values []string
		want   string
	}{
		{[]string{valid}, valid},
		{[]string{valid, valid}, ""},
		{[]string{strings.Repeat(valid, 7)}, ""},
		{[]string{strings.Replace(valid, "sql;", "private;", 1)}, ""},
		{[]string{strings.Replace(valid, "1.00", "NaN", 1)}, ""},
		{[]string{strings.Replace(valid, "1.00", "1.00;desc=private", 1)}, ""},
		{[]string{strings.Replace(valid, "proof;", "sql;", 1)}, ""},
	} {
		s.owner.pair.client.Transport = defenseTransport(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Server-Timing": tc.values},
				ContentLength: 2, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		})
		w := serveOwner(t, h, generationRequest("GET", workbenchStatusPath, "", cookie, meta), 200)
		if w.Body.String() != "{}" || w.Header().Get("Server-Timing") != tc.want {
			t.Fatal("incorrect timing or payload")
		}
	}
}

func TestWorkbenchWithholdsInvalidStatus(t *testing.T) {
	s := workbenchFixture(t)
	h := s.Handler()
	cookie, meta := offlineSignIn(t, h, s.owner.cookieName())
	for _, n := range []int{workbenchStatusLimit - 1, workbenchStatusLimit, workbenchStatusLimit + 1} {
		s.owner.pair.client.Transport = defenseTransport(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, ContentLength: -1, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", n)))}, nil
		})
		expected := 200
		if n > workbenchStatusLimit {
			expected = 502
		}
		serveOwner(t, h, generationRequest("GET", workbenchStatusPath, "", cookie, meta), expected)
	}
	s.owner.pair.client.Transport = defenseTransport(func(r *http.Request) (*http.Response, error) {
		s.owner.revoke(s.owner.active)
		return &http.Response{StatusCode: 200, ContentLength: 8, Body: io.NopCloser(strings.NewReader("withheld"))}, nil
	})
	w := serveOwner(t, h, generationRequest("GET", workbenchStatusPath, "", cookie, meta), 401)
	if strings.Contains(w.Body.String(), "withheld") {
		t.Fatal("retired Workbench status released")
	}
}

type workbenchDelayedBody struct{ revoke func() }

func (b workbenchDelayedBody) Read(data []byte) (int, error) {
	b.revoke()
	return copy(data, "private"), io.EOF
}

func TestWorkbenchWithholdsDelayedCase(t *testing.T) {
	s := workbenchFixture(t)
	h := s.Handler()
	cookie, meta := offlineSignIn(t, h, s.owner.cookieName())
	s.owner.pair.client.Transport = defenseTransport(func(r *http.Request) (*http.Response, error) {
		body := workbenchDelayedBody{func() { s.owner.revoke(s.owner.active) }}
		return &http.Response{StatusCode: 200, ContentLength: 7, Body: io.NopCloser(body)}, nil
	})
	w := serveOwner(t, h, generationRequest("GET", "/api/v1/cases", "", cookie, meta), 401)
	if strings.Contains(w.Body.String(), "private") {
		t.Fatal("released a revoked case")
	}
}

func TestWorkbenchRecoveryCookieIsolation(t *testing.T) {
	jar, _ := cookiejar.New(nil)
	first, _ := url.Parse("http://127.0.0.1:8827/api")
	other, _ := url.Parse("http://127.0.0.1:8828/api")
	name := func(root string) string {
		return (&ownerSessions{workbench: true, profile: filepath.Join(root, "session", "pair.json")}).cookieName()
	}
	jar.SetCookies(first, []*http.Cookie{{Name: name("main"), Path: "/api", Value: "primary"}})
	jar.SetCookies(other, []*http.Cookie{{Name: name("recovery"), Path: "/api", Value: "secondary"}})
	if len(jar.Cookies(first)) != 2 {
		t.Fatal("shared browser lost primary cookie")
	}
	jar.SetCookies(other, []*http.Cookie{{Name: name("recovery"), Path: "/api", MaxAge: -1}})
	if cookies := jar.Cookies(first); len(cookies) != 1 || cookies[0].Value != "primary" {
		t.Fatal("recovery logout displaced primary")
	}
}
