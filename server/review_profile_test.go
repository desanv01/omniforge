package server

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

const reviewLinks = "/api/v1/cases/" + testPairID + "/review/links"

func TestReviewEditionExclusiveLaunch(t *testing.T) {
	s := offlineFixture(t, true)
	t.Setenv("ARTEX_PG_DSN", "postgresql://synthetic@127.0.0.1:54100/test?sslmode=disable")
	const addr = "127.0.0.1:8817"
	if !ValidDefenseLaunch(addr, "") || !ValidDefenseLaunch("127.0.0.1:54500", "") {
		t.Fatal("paired Review launch refused")
	}
	for _, port := range []string{"8787", "8797", "8807", "08817"} {
		if ValidDefenseLaunch("127.0.0.1:"+port, "") {
			t.Fatalf("unexpected Review port %s", port)
		}
	}
	for _, tc := range []struct{ key, value string }{
		{"OMNIFORGE_REVIEW", ""}, {"OMNIFORGE_REVIEW", "0"}, {"OMNIFORGE_REVIEW", "yes"},
		{"OMNIFORGE_INVESTIGATIONS", "1"}, {"OMNIFORGE_DEFENSE_HISTORY_ONLY", "1"},
		{"OMNIFORGE_DEFENSE", "0"}, {"OMNIFORGE_DEFENSE", ""},
	} {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			if ValidDefenseLaunch(addr, "") {
				t.Fatal("malformed Review launch admitted")
			}
			serveOwner(t, s.Handler(), ownerRequest("GET", "/api/health", "", nil), 503)
		})
	}
	if err := os.Unsetenv("OMNIFORGE_DEFENSE"); err != nil {
		t.Fatal(err)
	}
	if !defenseRequested() || ValidDefenseLaunch(addr, "") {
		t.Fatal("Review without Defense must fail before general startup")
	}
	serveOwner(t, (&Server{}).Handler(), ownerRequest("GET", "/api/health", "", nil), 503)
}

func TestReviewEditionRoutesRequireReviewEdition(t *testing.T) {
	s := defenseFixture(t)
	h := s.Handler()
	status := serveOwner(t, h, ownerRequest("GET", "/api/auth/status", "", nil), 200)
	if strings.Contains(status.Body.String(), `"review":true`) {
		t.Fatal("Defense advertised Review")
	}
	cookie, meta := defenseSignIn(t, h)
	for _, method := range []string{"GET", "POST"} {
		serveOwner(t, h, generationRequest(method, reviewLinks, "", cookie, meta), 404)
	}
	serveOwner(t, h, generationRequest("GET", reviewLinks+"/"+comparison, "", cookie, meta), 404)
	t.Setenv("OMNIFORGE_REVIEW", "1")
	serveOwner(t, s.Handler(), ownerRequest("GET", "/api/health", "", nil), 503)
}

func TestReviewEditionPairedLinks(t *testing.T) {
	s := offlineFixture(t, true)
	h := s.Handler()
	status := serveOwner(t, h, ownerRequest("GET", "/api/auth/status", "", nil), 200)
	var flags map[string]bool
	if json.Unmarshal(status.Body.Bytes(), &flags) != nil || !flags["defense"] || !flags["review"] || !flags["integrated"] {
		t.Fatal("missing Review capabilities")
	}
	serveOwner(t, h, ownerRequest("GET", reviewLinks, "", nil), 401)
	cookie, meta := offlineSignIn(t, h, "omniforge_review_session")
	for _, name := range []string{ownerCookie, "omniforge_defense_session"} {
		earlier := *cookie
		earlier.Name = name
		serveOwner(t, h, generationRequest("GET", reviewLinks, "", &earlier, meta), 401)
	}
	binding := sessionBinding(s.owner.active)
	for _, tc := range []struct{ method, path, body, key string }{
		{"GET", reviewLinks, "", ""},
		{"GET", "/api/v1/cases/" + testPairID + "/review/relationships", "", ""},
		{"POST", reviewLinks, `{"expected_revision":1}`, strings.Repeat("a", 128)},
		{"GET", reviewLinks + "/" + comparison, "", ""},
		{"GET", defenseRoot + "overview", "", ""},
	} {
		s.owner.pair.client.Transport = defenseTransport(func(r *http.Request) (*http.Response, error) {
			var body []byte
			var err error
			if r.Body != nil {
				body, err = io.ReadAll(r.Body)
			}
			if err != nil || string(body) != tc.body || r.Method != tc.method || r.URL.RequestURI() != tc.path ||
				r.Header.Get("Idempotency-Key") != tc.key || r.Header.Get("X-OmniForge-Owner-Binding") != binding ||
				r.Header.Get("X-OmniForge-Principal") != testPairID || r.Header.Get("Authorization") != "Bearer "+testPairToken ||
				r.Header.Get("Cookie") != "" || r.Header.Get("X-OmniForge-Session") != "" {
				t.Fatal("incorrect Review dispatch")
			}
			return &http.Response{StatusCode: 200, ContentLength: 2, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		})
		r := generationRequest(tc.method, tc.path, tc.body, cookie, meta)
		r.Header.Set("X-OmniForge-Owner-Binding", "untrusted")
		if tc.key != "" {
			r.Header.Set("Idempotency-Key", tc.key)
		}
		if w := serveOwner(t, h, r, 200); w.Body.String() != "{}" {
			t.Fatal("missing response")
		}
	}
	w := serveOwner(t, h, ownerRequest("POST", "/api/auth/logout", "", cookie), 200)
	if c := w.Result().Cookies()[0]; c.Name != cookie.Name || c.MaxAge >= 0 {
		t.Fatal("logout did not retire Review cookie")
	}
	serveOwner(t, h, generationRequest("GET", reviewLinks, "", cookie, meta), 401)
}

func TestReviewEditionRejectsAmbiguousLinks(t *testing.T) {
	s := offlineFixture(t, true)
	h := s.Handler()
	cookie, meta := offlineSignIn(t, h, "omniforge_review_session")
	serveOwner(t, h, ownerRequest("GET", reviewLinks, "", cookie), 401)
	stale := generationRequest("GET", reviewLinks, "", cookie, meta)
	stale.Header.Set("X-OmniForge-Session", "stale")
	serveOwner(t, h, stale, 401)
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"GET", reviewLinks + "?limit=1", 422},
		{"GET", "/api/v1/cases/" + testPairID + "/review/relationships?limit=1", 422},
		{"POST", "/api/v1/cases/" + testPairID + "/review/relationships", 404},
		{"GET", reviewLinks + "?", 422},
		{"GET", reviewLinks + "/" + comparison + "?&", 422},
		{"POST", reviewLinks + "?expected_revision=1", 422},
		{"GET", "/api/v1/cases/1/review/links", 422},
		{"GET", reviewLinks + "/" + strings.ToUpper(comparison), 422},
		{"GET", reviewLinks + "/00000000-0000-0000-0000-000000000000", 422},
		{"GET", reviewLinks + "/%31", 400},
		{"GET", reviewLinks + "/../links", 400},
		{"POST", reviewLinks + "/" + comparison, 404},
		{"HEAD", reviewLinks, 405},
		{"DELETE", reviewLinks, 405},
		{"GET", "/api/v1/ai/status", 404},
	} {
		serveOwner(t, h, generationRequest(tc.method, tc.path, "", cookie, meta), tc.status)
	}
	for _, keys := range [][]string{nil, {""}, {"one", "two"}, {"a b"}, {"é"}, {strings.Repeat("x", 129)}} {
		r := generationRequest("POST", reviewLinks, "{}", cookie, meta)
		for _, key := range keys {
			r.Header.Add("Idempotency-Key", key)
		}
		serveOwner(t, h, r, 400)
	}
	read := generationRequest("GET", reviewLinks, "", cookie, meta)
	read.Header.Set("Idempotency-Key", "write-only")
	serveOwner(t, h, read, 400)
	large := generationRequest("POST", reviewLinks, strings.Repeat("x", defenseRequestLimit+1), cookie, meta)
	large.Header.Set("Idempotency-Key", "large")
	large.ContentLength = -1
	large.TransferEncoding = []string{"chunked"}
	serveOwner(t, h, large, 413)
}

func TestReviewEditionWithholdsRetiredResponse(t *testing.T) {
	s := offlineFixture(t, true)
	h := s.Handler()
	cookie, meta := offlineSignIn(t, h, "omniforge_review_session")
	s.owner.pair.client.Transport = defenseTransport(func(r *http.Request) (*http.Response, error) {
		s.owner.revoke(s.owner.active)
		return &http.Response{StatusCode: 200, ContentLength: 8, Body: io.NopCloser(strings.NewReader("withheld"))}, nil
	})
	w := serveOwner(t, h, generationRequest("GET", reviewLinks+"/"+comparison, "", cookie, meta), 401)
	if strings.Contains(w.Body.String(), "withheld") {
		t.Fatal("retired Review link released")
	}
}
