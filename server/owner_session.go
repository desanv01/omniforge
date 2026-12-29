package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	ownerCookie   = "omniforge_session"
	ownerLifetime = 8 * time.Hour
)

// One local owner, one active generation. Replacing the generation also closes
// EventSource requests and cancels in-flight calls to the private core.
type ownerSessions struct {
	oidc      workbenchOIDC
	mu        sync.Mutex
	defense   bool
	review    bool
	workbench bool
	recovery  workbenchRecovery
	active    *ownerSession
	profile   string
	pair      *corePairing
	setupHash []byte
}

type ownerSession struct {
	federated                *workbenchOIDCSession
	secretHash, passwordHash [sha256.Size]byte
	id, scope                string
	paired                   bool
	expires                  time.Time
	ctx                      context.Context
	cancel                   context.CancelFunc
}

type ownerSessionKey struct{}

func newOwnerSessions(profile string) *ownerSessions {
	workbench := os.Getenv("OMNIFORGE_WORKBENCH") == "1"
	o := &ownerSessions{
		profile: profile, pair: loadCorePairing(profile),
		defense: defenseRequested(), review: workbench || os.Getenv("OMNIFORGE_REVIEW") == "1",
		workbench: workbench,
	}
	if workbench {
		o.oidc = loadWorkbenchOIDC(profile, o.pair)
	}
	value := os.Getenv("OMNIFORGE_SETUP_SHA256")
	if digest, err := hex.DecodeString(value); err == nil && len(digest) == sha256.Size && value == hex.EncodeToString(digest) {
		o.setupHash = digest
	}
	return o
}

func (o *ownerSessions) acceptsSetup(r *http.Request) bool {
	values := r.Header.Values("X-OmniForge-Setup")
	if len(values) != 1 || len(values[0]) == 0 || len(values[0]) > 256 {
		return false
	}
	hash := sha256.Sum256([]byte(values[0]))
	o.mu.Lock()
	defer o.mu.Unlock()
	return hmac.Equal(hash[:], o.setupHash)
}

func (o *ownerSessions) clearLocked() {
	o.oidc.clearLocked()
	if o.active != nil {
		o.active.cancel()
		o.active = nil
	}
}

func (o *ownerSessions) revoke(session *ownerSession) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.active != session {
		return false
	}
	o.clearLocked()
	return true
}

func ownerSessionCookie(r *http.Request, value string) *http.Cookie {
	c := &http.Cookie{Name: ownerCookie, Value: value, Path: "/api", HttpOnly: true,
		Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode}
	if value == "" {
		c.MaxAge = -1
	}
	return c
}

// Cookies share a host across ports. Never overwrite or authenticate with an
// earlier installation's cookie when another edition starts or stops.
func (o *ownerSessions) cookieName() string {
	if o.workbench {
		// Cookies ignore ports. Separate recovery from the primary installation
		// even when the restored case owner has the same principal ID.
		root := filepath.Dir(filepath.Dir(o.profile))
		scope := sha256.Sum256([]byte(root))
		return "omniforge_workbench_session_" + hex.EncodeToString(scope[:12])
	}
	if o.review {
		return "omniforge_review_session"
	}
	if o.defense {
		return "omniforge_defense_session"
	}
	return ownerCookie
}

func (o *ownerSessions) setCookie(w http.ResponseWriter, r *http.Request, value string) {
	c := ownerSessionCookie(r, value)
	c.Name = o.cookieName()
	http.SetCookie(w, c)
}

func (session *ownerSession) describe(w http.ResponseWriter) {
	writeJSON(w, 200, map[string]any{
		"authenticated": true, "session_id": session.id, "owner_scope": session.scope,
		"paired": session.paired, "expires_at": session.expires.UTC(),
	})
}

func (s *Server) issueOwnerSession(w http.ResponseWriter, r *http.Request, verified string) {
	o := s.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	o.setupHash = nil
	// A simultaneous password change must win over an older bcrypt check.
	stored, ok, err := s.m.pg.GetSetting(authPassKey)
	if err != nil || !ok || stored != verified || r.Context().Err() != nil {
		writeErr(w, 401, authErrUnauthorized)
		return
	}
	paired := o.pair.current(o.profile)
	if o.workbench && !paired {
		o.clearLocked()
		writeErr(w, 503, "Restart the local application")
		return
	}
	// A stable, public cache partition, distinct from the credential and
	// generation. The client cannot use this label to select a principal.
	scope := hmac.New(sha256.New, s.jwtKey)
	scope.Write([]byte("omniforge/owner-scope/v1\x00"))
	if paired {
		scope.Write([]byte(o.pair.principal))
	}
	var raw [32]byte
	rand.Read(raw[:])
	secret := base64.RawURLEncoding.EncodeToString(raw[:])
	o.clearLocked()
	expires := time.Now().Add(ownerLifetime)
	ctx, cancel := context.WithDeadline(s.ctx, expires)
	o.active = &ownerSession{
		id: uuid.NewString(), scope: hex.EncodeToString(scope.Sum(nil)), paired: paired,
		secretHash: sha256.Sum256([]byte(secret)), passwordHash: sha256.Sum256([]byte(verified)),
		expires: expires, ctx: ctx, cancel: cancel,
	}
	o.setCookie(w, r, secret)
	o.active.describe(w)
}

func (s *Server) authenticatedOwner(r *http.Request) *ownerSession {
	cookies := r.CookiesNamed(s.owner.cookieName())
	if len(cookies) != 1 || len(cookies[0].Value) != 43 {
		return nil
	}
	hash := sha256.Sum256([]byte(cookies[0].Value))
	o := s.owner
	o.mu.Lock()
	session := o.active
	o.mu.Unlock()
	if session == nil || !hmac.Equal(hash[:], session.secretHash[:]) {
		return nil
	}
	if session.ctx.Err() != nil || !time.Now().Before(session.expires) ||
		session.paired != o.pair.current(o.profile) {
		o.revoke(session)
		return nil
	}
	// Also invalidate a session after an out-of-process password reset.
	password, ok, err := s.m.pg.GetSetting(authPassKey)
	if err != nil || !ok || sha256.Sum256([]byte(password)) != session.passwordHash || !s.oidcSessionAlive(session.ctx, session) {
		o.revoke(session)
		return nil
	}
	if session.ctx.Err() != nil {
		return nil
	}
	return session
}

func (s *Server) ownerSession(w http.ResponseWriter, r *http.Request) {
	r.Context().Value(ownerSessionKey{}).(*ownerSession).describe(w)
}

func (s *Server) ownerLogout(w http.ResponseWriter, r *http.Request) {
	if !s.owner.revoke(r.Context().Value(ownerSessionKey{}).(*ownerSession)) {
		writeErr(w, 401, authErrUnauthorized)
		return
	}
	s.owner.setCookie(w, r, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) changeOwnerPassword(w http.ResponseWriter, r *http.Request, old, replacement string) {
	o := s.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	session := r.Context().Value(ownerSessionKey{}).(*ownerSession)
	if o.active != session || session.ctx.Err() != nil || session.passwordHash != sha256.Sum256([]byte(old)) {
		writeErr(w, 401, authErrUnauthorized)
		return
	}
	result, err := s.m.pg.ExecContext(r.Context(),
		"UPDATE settings SET value=$1, updated_at=CURRENT_TIMESTAMP WHERE key=$2 AND value=$3",
		replacement, authPassKey, old)
	// Even an ambiguous update invalidates the old generation.
	o.clearLocked()
	o.setCookie(w, r, "")
	if err != nil {
		writeErr(w, 503, errMgmtPGUnavailable)
		return
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		writeErr(w, 401, authErrUnauthorized)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func localOwnerRequest(r *http.Request) bool {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil || host != "127.0.0.1" {
		return false
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 || strconv.Itoa(int(n)) != port {
		return false
	}
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || peer != "127.0.0.1" {
		return false
	}
	if local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && local.String() != r.Host {
		return false
	}
	scheme := "http://"
	if r.TLS != nil {
		scheme = "https://"
	}
	if values := r.Header.Values("Sec-Fetch-Site"); len(values) != 0 &&
		(len(values) != 1 || values[0] != "same-origin" && values[0] != "none") {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return r.Method == http.MethodGet || r.Method == http.MethodHead
	}
	return len(origins) == 1 && origins[0] == scheme+r.Host
}

// No standalone CORS, JWT, URL-token or prototype credential fallback here.
func (s *Server) integratedHandler(legacy, web http.Handler) http.Handler {
	core := s.coreRoutes()
	defense := s.owner.defense
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		if s.owner.workbench && (p == "/cases/" || p == "/cases") {
			w.Header().Set("Referrer-Policy", "strict-origin")
		}
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		if p != "/api" && !strings.HasPrefix(p, "/api/") {
			if defense && r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.NotFound(w, r)
				return
			}
			web.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
		if defense && (r.URL.RawPath != "" || path.Clean(p) != p ||
			r.Method == http.MethodGet && (r.ContentLength != 0 || len(r.TransferEncoding) != 0)) {
			coreError(w, 400, "invalid_request", "validation", "Invalid request")
			return
		}
		if defense && r.Method != http.MethodGet && r.Method != http.MethodPost {
			coreError(w, 405, "method_not_allowed", "method_not_allowed", "Method not allowed")
			return
		}
		if s.owner.workbench && strings.HasPrefix(p, "/api/auth/oidc/") {
			s.serveWorkbenchOIDC(w, r)
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		if !localOwnerRequest(r) || err != nil || query.Has("token") ||
			len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("X-OmniForge-Principal")) != 0 {
			coreError(w, 403, "request_rejected", "forbidden", "Use the local application origin")
			return
		}
		// Never admit an unpaired Workbench login or setup after a pairing
		// change. Authenticated requests recheck and retire the old session.
		if s.owner.workbench && (p == "/api/auth/init" || p == "/api/auth/login") && !s.owner.pair.current(s.owner.profile) {
			coreError(w, 503, "pairing_required", "unsupported", "Restart the local application")
			return
		}
		if strings.HasPrefix(p, "/api/auth/") {
			r.Body = http.MaxBytesReader(w, r.Body, 8192)
		}
		if s.owner.workbench && strings.HasPrefix(p, "/api/auth/recovery/") {
			s.serveWorkbenchRecovery(w, r)
			return
		}
		if (defense || personalInvestigations()) && p == "/api/internal/owner-check" {
			s.confirmCoreSession(w, r)
			return
		}
		switch p {
		case "/api/auth/status", "/api/auth/init", "/api/auth/login", "/api/health":
			legacy.ServeHTTP(w, r)
			return
		}
		session := s.authenticatedOwner(r)
		if session == nil {
			coreError(w, 401, "authentication_required", "unauthenticated", authErrUnauthorized)
			return
		}
		if !defense && personalInvestigations() && r.Method != http.MethodGet && r.Method != http.MethodHead &&
			(strings.HasPrefix(p, "/api/llm") || strings.HasPrefix(p, "/api/model") ||
				strings.HasSuffix(p, "/llm") || strings.HasSuffix(p, "/profile")) {
			coreError(w, 403, "personal_ai_only", "forbidden", "Use AI and privacy in the personal workspace")
			return
		}
		// A different tab may have signed in since this view was opened.
		// Check its public generation against the cookie's authenticated
		// session without retiring the newer owner's session on mismatch.
		isCore := p == "/api/v1" || strings.HasPrefix(p, "/api/v1/")
		isHistorical := p == "/api/defensive/cases" || strings.HasPrefix(p, "/api/defensive/cases/")
		isOwnerChange := s.owner.workbench && (p == "/api/auth/logout" || p == "/api/auth/change-password")
		generation := r.Header.Values("X-OmniForge-Session")
		if (isCore || isOwnerChange || defense && !strings.HasPrefix(p, "/api/auth/") || isHistorical && len(generation) != 0) &&
			(len(generation) != 1 || generation[0] != session.id) {
			coreError(w, 401, "session_changed", "unauthenticated", "Refresh the application session")
			return
		}
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		stop := context.AfterFunc(session.ctx, cancel)
		defer stop()
		r = r.WithContext(context.WithValue(ctx, ownerSessionKey{}, session))
		if isCore {
			core.ServeHTTP(w, r)
			return
		}
		legacy.ServeHTTP(w, r)
	})
}
