package server

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/desanv01/omniforge/agent"
)

func TestIntegratedPersonalCurrentAILease(t *testing.T) {
	t.Setenv("OMNIFORGE_INVESTIGATIONS", "1")
	if _, err := (agent.Config{Model: "deepseek-flash", APIKey: "example"}).NewProvider(); err == nil {
		t.Fatal("unapproved caller acquired legacy transport")
	}
	var binding string
	core := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		binding = r.Header.Get("X-OmniForge-Owner-Binding")
		if r.URL.Path != "/api/v1/ai/status" || len(binding) != 64 || binding == strings.Repeat("a", 64) {
			t.Error("unbound proxy")
		}
		w.WriteHeader(200)
	}))
	defer core.Close()
	s := integratedTestServer(t, testPairing(t, core.URL, fmt.Sprintf("%x", sha256.Sum256(core.Certificate().Raw))))
	h := s.Handler()
	cookie, meta := signOwner(t, h, true)
	serveOwner(t, h, ownerRequest("POST", "/api/llm/test", "{}", cookie), 403)
	r := generationRequest("GET", "/api/v1/ai/status", "", cookie, meta)
	r.Header.Set("X-OmniForge-Owner-Binding", strings.Repeat("a", 64))
	serveOwner(t, h, r, 200)
	n := strings.Repeat("7", 64)
	check := func(key string, code int) {
		q := ownerRequest("GET", "/api/internal/owner-check", "", nil)
		q.Header.Del("Origin")
		q.Header.Set("X-Binding", binding)
		q.Header.Set("X-Nonce", n)
		q.Header.Set("X-Proof", ownerProof(key, "ask", binding, n))
		w := serveOwner(t, h, q, code)
		if code == 200 && w.Body.String() != ownerProof(key, "alive", binding, n) {
			t.Fatal("invalid response")
		}
	}
	check("not-the-key", 403)
	check(testPairToken, 200)
	serveOwner(t, h, ownerRequest("POST", "/api/auth/logout", "", cookie), 200)
	check(testPairToken, 403)
}
