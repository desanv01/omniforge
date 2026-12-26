package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"time"
)

func personalInvestigations() bool { return os.Getenv("OMNIFORGE_INVESTIGATIONS") == "1" }

func sessionBinding(session *ownerSession) string {
	d := sha256.Sum256(append([]byte("omniforge/ai-session/v1:"), session.secretHash[:]...))
	return hex.EncodeToString(d[:])
}

func ownerProof(token, purpose, binding, nonce string) string {
	m := hmac.New(sha256.New, []byte(token))
	m.Write([]byte("owner-check/v1:" + purpose + ":" + binding + ":" + nonce))
	return hex.EncodeToString(m.Sum(nil))
}

// A queued job must recheck the actual Go session. A browser generation or a
// stale bearer token cannot establish that a session is still alive.
func (s *Server) confirmCoreSession(w http.ResponseWriter, r *http.Request) {
	pair := s.owner.pair
	b, n, proof := r.Header.Get("X-Binding"), r.Header.Get("X-Nonce"), r.Header.Get("X-Proof")
	if r.Method != "GET" || len(b) != 64 || len(n) != 64 ||
		s.owner.defense && (r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("X-Binding")) != 1 ||
			len(r.Header.Values("X-Nonce")) != 1 || len(r.Header.Values("X-Proof")) != 1) ||
		!pair.current(s.owner.profile) ||
		!hmac.Equal([]byte(proof), []byte(ownerProof(pair.token, "ask", b, n))) {
		w.WriteHeader(403)
		return
	}
	s.owner.mu.Lock()
	session := s.owner.active
	s.owner.mu.Unlock()
	if session == nil || !session.paired || session.ctx.Err() != nil || !time.Now().Before(session.expires) ||
		!hmac.Equal([]byte(b), []byte(sessionBinding(session))) {
		w.WriteHeader(403)
		return
	}
	stored, ok, err := s.m.pg.GetSetting(authPassKey)
	if err != nil || !ok || sha256.Sum256([]byte(stored)) != session.passwordHash || session.ctx.Err() != nil ||
		s.owner.defense && (!pair.current(s.owner.profile) || !time.Now().Before(session.expires)) {
		w.WriteHeader(403)
		return
	}
	if !s.oidcSessionAlive(session.ctx, session) {
		s.owner.revoke(session)
		w.WriteHeader(403)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	io.WriteString(w, ownerProof(pair.token, "alive", b, n))
}
