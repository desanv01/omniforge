package server

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWorkbenchOwnerChangesRequireCurrentView(t *testing.T) {
	s := workbenchFixture(t)
	h := s.Handler()
	_, old := offlineSignIn(t, h, s.owner.cookieName())
	login := serveOwner(t, h, ownerRequest("POST", "/api/auth/login", testLogin, nil), 200)
	cookie := login.Result().Cookies()[0]
	var current map[string]any
	if json.Unmarshal(login.Body.Bytes(), &current) != nil || current["session_id"] == old["session_id"] {
		t.Fatal("fixture did not rotate the generation")
	}
	active := s.owner.active
	const change = `{"old_password":"test-local-only","new_password":"after-change"}`
	for _, tc := range []struct{ path, body string }{
		{"/api/auth/logout", ""}, {"/api/auth/change-password", change},
	} {
		// A stale tab still sends the current session cookie.
		for _, ids := range [][]string{nil, {old["session_id"].(string)}, {current["session_id"].(string), old["session_id"].(string)}} {
			r := ownerRequest("POST", tc.path, tc.body, cookie)
			for _, id := range ids {
				r.Header.Add("X-OmniForge-Session", id)
			}
			w := serveOwner(t, h, r, 401)
			if !strings.Contains(w.Body.String(), "session_changed") || len(w.Result().Cookies()) != 0 ||
				s.owner.active != active || active.ctx.Err() != nil {
				t.Fatal("stale action affected the active session")
			}
			serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", cookie), 200)
		}
	}

	wrong := strings.Replace(change, "test-local-only", "wrong", 1)
	serveOwner(t, h, generationRequest("POST", "/api/auth/change-password", wrong, cookie, current), 401)
	serveOwner(t, h, generationRequest("POST", "/api/auth/change-password", change, cookie, current), 200)
	serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", cookie), 401)
	serveOwner(t, h, ownerRequest("POST", "/api/auth/login", testLogin, nil), 401)
	login = serveOwner(t, h, ownerRequest("POST", "/api/auth/login",
		strings.Replace(testLogin, "test-local-only", "after-change", 1), nil), 200)
	if json.Unmarshal(login.Body.Bytes(), &current) != nil {
		t.Fatal("invalid sign-in after password change")
	}
	cookie = login.Result().Cookies()[0]
	logout := serveOwner(t, h, generationRequest("POST", "/api/auth/logout", "", cookie, current), 200)
	if len(logout.Result().Cookies()) != 1 || logout.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatal("logout failed to clear the active cookie")
	}
	serveOwner(t, h, ownerRequest("GET", "/api/auth/session", "", cookie), 401)
}
