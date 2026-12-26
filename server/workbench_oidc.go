package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

const oidcSetting = "auth.workbench_oidc_v1"

// The profile is immutable. All ceremony state belongs to ownerSessions.mu.
type workbenchOIDC struct {
	provider *oidcProvider
	flow     *oidcFlow
	pending  *oidcPending
}

func (o *workbenchOIDC) clearLocked() { o.flow, o.pending = nil, nil }

type oidcFlow struct {
	state, nonce, verifier, browser, key string
	before                               *ownerSession
	link, spent                          bool
	revision                             int64
	binding                              string
	started                              time.Time
}

type oidcPending struct {
	token   string
	flow    *oidcFlow
	fed     *workbenchOIDCSession
	expires time.Time
}

type workbenchOIDCSession struct {
	access, subject string
	revision        int64
	expires         time.Time
}

// The durable link contains an installation-specific reference to the
// issuer/subject pair. No token, email, password, or raw subject is stored.
type oidcRecord struct {
	Revision  int64     `json:"revision"`
	Identity  string    `json:"identity"`
	Operation string    `json:"operation"`
	At        time.Time `json:"at"`
	MAC       string    `json:"mac"`
}

func (s *Server) oidcMAC(record oidcRecord) string {
	record.MAC = ""
	data, _ := json.Marshal(record)
	return s.recoveryTag("oidc-record", string(data))
}

type oidcSnapshot struct {
	record                 oidcRecord
	raw, password, binding string
	ready                  bool
}

func (s *Server) identityRef(binding, subject string) string {
	return s.recoveryTag("oidc-subject", binding, oidcIssuer, oidcClientID, subject)
}

// Call under ownerSessions.mu. Re-read the same password and recovery
// verifier as local login. A changed password or enrollment breaks old links.
func (s *Server) oidcState(tx *sql.Tx) (oidcSnapshot, bool) {
	var snap oidcSnapshot
	o := s.owner
	p := o.oidc.provider
	if !p.current() || !o.pair.current(o.profile) || tx.QueryRow("SELECT value FROM settings WHERE key=$1", authPassKey).Scan(&snap.password) != nil || snap.password == "" {
		return snap, false
	}
	err := tx.QueryRow("SELECT value FROM settings WHERE key=$1", oidcSetting).Scan(&snap.raw)
	if err != sql.ErrNoRows && (err != nil || len(snap.raw) > 2048 || !oidcObject([]byte(snap.raw), &snap.record) ||
		snap.record.Revision < 1 || !hmac.Equal([]byte(snap.record.MAC), []byte(s.oidcMAC(snap.record)))) {
		return snap, false
	}
	rec, _, err := s.readRecovery(tx)
	if err != nil || o.recovery.blocked {
		return snap, true
	}
	state, _ := rec.status(s.recoveryTag("password", snap.password), time.Now())
	if state != "enrolled" {
		return snap, true
	}
	user := o.recovery.protection
	if user == nil {
		user = windowsRecovery{}
	}
	verifier, err := user.protect("factor:"+rec.Password, rec.Verifier, false)
	if err == nil && len(verifier) == 43 {
		snap.binding = s.recoveryTag("oidc-install", p.workspace, p.kid, p.key.N.Text(16), rec.Password, string(verifier))
		snap.ready = true
	}
	return snap, true
}

func (s *Server) oidcRead(ctx context.Context) (oidcSnapshot, bool) {
	tx, err := s.m.pg.BeginTx(ctx, nil)
	if err != nil {
		return oidcSnapshot{}, false
	}
	defer tx.Rollback()
	return s.oidcState(tx)
}

// No network call for a local session. Calls to the local fixture never
// hold the owner lock. Recheck revocation after the delayed response.
func (s *Server) oidcSessionAlive(ctx context.Context, session *ownerSession) bool {
	fed := session.federated
	if fed == nil {
		return true
	}
	o := s.owner
	if !o.oidc.provider.active(ctx, fed) {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	snap, ok := s.oidcRead(ctx)
	return ok && snap.ready && o.active == session && session.ctx.Err() == nil && time.Now().Before(fed.expires) &&
		snap.record.Revision == fed.revision && snap.record.Identity == s.identityRef(snap.binding, fed.subject)
}

func oidcSecret() string {
	var raw [32]byte
	rand.Read(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func (s *Server) oidcBrowserCookie(value string) *http.Cookie {
	age := 120
	if value == "" {
		age = -1
	}
	return &http.Cookie{Name: s.owner.cookieName() + "_oidc", Path: oidcCallback, Value: value, MaxAge: age,
		HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

func rejectOIDC(w http.ResponseWriter) {
	writeErr(w, 403, "Local Keycloak could not be verified. Use local password sign-in.")
}

func (s *Server) serveWorkbenchOIDC(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	o := s.owner
	p := o.oidc.provider
	if !o.workbench || r.TLS != nil || len(r.Header.Values("Authorization")) != 0 ||
		len(r.Header.Values("X-OmniForge-Principal")) != 0 || p != nil && r.Host != p.host {
		rejectOIDC(w)
		return
	}
	if r.Method == "GET" && r.URL.Path == oidcCallback {
		s.oidcReturn(w, r)
		return
	}
	if !localOwnerRequest(r) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		rejectOIDC(w)
		return
	}
	gens := r.Header.Values("X-OmniForge-Session")
	status := r.Method == "GET" && r.URL.Path == oidcBase+"status"
	start := r.Method == "POST" && r.URL.Path == oidcBase+"start"
	link := r.Method == "POST" && r.URL.Path == oidcBase+"link"
	unlink := r.Method == "POST" && r.URL.Path == oidcBase+"unlink"
	if status && len(gens) == 0 {
		writeJSON(w, 200, map[string]bool{"available": p.current() && o.pair.current(o.profile)})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	var purpose, password, approval string
	revision := int64(-1)
	switch {
	case status:
		if len(r.Header.Values("Idempotency-Key")) != 0 {
			writeErr(w, 400, authErrBadRequest)
			return
		}
	case start, link, unlink:
		fields := map[string]any{"expected_revision": &revision}
		if start {
			fields["purpose"] = &purpose
			if len(gens) == 0 {
				delete(fields, "expected_revision")
			}
		} else {
			fields["current_password"] = &password
			if link {
				fields["link_token"] = &approval
			}
		}
		if !decodeRecovery(r, fields) || start && purpose != "login" && purpose != "link" ||
			(purpose == "login") != (len(gens) == 0) || len(gens) > 0 && revision < 0 ||
			!start && (len(password) == 0 || len(password) > 72) {
			writeErr(w, 400, authErrBadRequest)
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	var session *ownerSession
	if purpose != "login" {
		session = s.authenticatedOwner(r)
		if session == nil || !session.paired || len(gens) != 1 || gens[0] != session.id {
			writeErr(w, 401, authErrUnauthorized)
			return
		}
	}
	if status && p == nil {
		writeJSON(w, 200, map[string]any{"available": false, "local": session.federated == nil, "ready": false, "linked": false, "revision": 0})
		return
	}
	if !p.current() {
		rejectOIDC(w)
		return
	}
	if link || unlink {
		s.oidcChange(w, r, session, revision, password, approval, link)
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	snap, ok := s.oidcRead(r.Context())
	if !ok || session != nil && (session != o.active || session.ctx.Err() != nil || session.passwordHash != sha256.Sum256([]byte(snap.password))) {
		rejectOIDC(w)
		return
	}
	linked := snap.record.Identity != ""
	if status {
		out := map[string]any{"available": true, "local": session.federated == nil, "ready": snap.ready, "linked": linked, "revision": snap.record.Revision}
		if pending := o.oidc.pending; pending != nil && pending.valid(session, snap) {
			out["pending"] = map[string]string{"issuer": oidcIssuer, "subject": pending.fed.subject, "link_token": pending.token}
		}
		writeJSON(w, 200, out)
		return
	}
	login := purpose == "login"
	if !snap.ready || login != linked || !login && (revision != snap.record.Revision || session.federated != nil) {
		rejectOIDC(w)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	flow := o.oidc.flow
	if flow != nil && flow.key == key {
		if flow.spent || flow.link == login || flow.before != o.active || flow.binding != snap.binding ||
			flow.revision != snap.record.Revision || time.Since(flow.started) >= 2*time.Minute {
			rejectOIDC(w)
			return
		}
	} else {
		flow = &oidcFlow{state: oidcSecret(), nonce: oidcSecret(), verifier: oidcSecret(), browser: oidcSecret(),
			before: o.active, link: !login, revision: snap.record.Revision, binding: snap.binding, started: time.Now(), key: key}
		o.oidc.flow, o.oidc.pending = flow, nil
	}
	http.SetCookie(w, s.oidcBrowserCookie(flow.browser))
	writeJSON(w, 200, map[string]string{"authorization_url": p.authorization(flow)})
}

func (pending *oidcPending) valid(session *ownerSession, snap oidcSnapshot) bool {
	return pending != nil && pending.flow.before == session && !time.Now().After(pending.expires) &&
		time.Now().Before(pending.fed.expires) && snap.ready && pending.flow.binding == snap.binding &&
		pending.flow.revision == snap.record.Revision && snap.record.Identity == ""
}

func (s *Server) oidcChange(w http.ResponseWriter, r *http.Request, session *ownerSession, revision int64, password, approval string, link bool) {
	o := s.owner
	o.mu.Lock()
	pending := o.oidc.pending
	o.mu.Unlock()
	if session.federated != nil || link && (pending == nil || pending.flow.before != session || pending.token != approval ||
		!o.oidc.provider.active(r.Context(), pending.fed)) {
		rejectOIDC(w)
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	tx, err := s.m.pg.BeginTx(r.Context(), nil)
	if err != nil {
		rejectOIDC(w)
		return
	}
	defer tx.Rollback()
	snap, ok := s.oidcState(tx)
	if !ok || o.active != session || session.ctx.Err() != nil || session.passwordHash != sha256.Sum256([]byte(snap.password)) ||
		bcrypt.CompareHashAndPassword([]byte(snap.password), []byte(password)) != nil {
		rejectOIDC(w)
		return
	}
	operation := s.recoveryTag("oidc-operation", r.Header.Get("Idempotency-Key"))
	if revision != snap.record.Revision || operation == snap.record.Operation ||
		link && (o.oidc.pending != pending || !pending.valid(session, snap)) || !link && snap.record.Identity == "" {
		writeErr(w, 409, "Refresh local sign-in status before continuing.")
		return
	}
	record := oidcRecord{Revision: revision + 1, Operation: operation, At: time.Now().UTC()}
	if link {
		record.Identity = s.identityRef(snap.binding, pending.fed.subject)
	}
	record.MAC = s.oidcMAC(record)
	body, _ := json.Marshal(record)
	var result sql.Result
	if snap.raw == "" {
		result, err = tx.Exec("INSERT INTO settings(key,value) VALUES ($1,$2) ON CONFLICT(key) DO NOTHING", oidcSetting, string(body))
	} else {
		result, err = tx.Exec("UPDATE settings SET value=$1, updated_at=CURRENT_TIMESTAMP WHERE key=$2 AND value=$3", string(body), oidcSetting, snap.raw)
	}
	if err != nil {
		rejectOIDC(w)
		return
	}
	o.oidc.clearLocked()
	if n, err := result.RowsAffected(); err != nil || n != 1 || !o.pair.current(o.profile) ||
		!o.oidc.provider.current() || session.ctx.Err() != nil || tx.Commit() != nil {
		rejectOIDC(w)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func refuseCallback(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Sec-Fetch-Mode") == "navigate" {
		w.Header().Set("Location", "/login/?identity=unavailable")
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	rejectOIDC(w)
}

func (s *Server) oidcReturn(w http.ResponseWriter, r *http.Request) {
	o := s.owner
	p := o.oidc.provider
	// A top-level navigation from Keycloak is same-site, never same-origin.
	// Permit that single exception only on this fixed GET callback.
	check := r.Clone(r.Context())
	site := r.Header.Values("Sec-Fetch-Site")
	if len(site) == 1 && site[0] == "same-site" {
		check.Header.Del("Sec-Fetch-Site")
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if !p.current() || !localOwnerRequest(check) || len(r.Header.Values("Origin")) != 0 ||
		len(r.URL.RawQuery) > 4096 || err != nil || q.Get("iss") != oidcIssuer || len(q.Get("state")) != 43 ||
		len(q.Get("code")) == 0 || len(q.Get("code")) > 2048 {
		refuseCallback(w, r)
		return
	}
	for key, values := range q {
		if len(values) != 1 || (key != "iss" && key != "state" && key != "code" && key != "session_state") {
			refuseCallback(w, r)
			return
		}
	}
	cookies := r.CookiesNamed(s.oidcBrowserCookie("").Name)
	o.mu.Lock()
	flow := o.oidc.flow
	if flow == nil || flow.spent || time.Since(flow.started) >= 2*time.Minute || len(cookies) != 1 ||
		flow.browser != cookies[0].Value || flow.state != q.Get("state") || flow.before != o.active || !o.pair.current(o.profile) {
		o.mu.Unlock()
		refuseCallback(w, r)
		return
	}
	flow.spent = true
	o.mu.Unlock()
	http.SetCookie(w, s.oidcBrowserCookie(""))
	if flow.link && s.authenticatedOwner(r) != flow.before {
		refuseCallback(w, r)
		return
	}
	fed := p.exchange(r.Context(), flow, q.Get("code"))
	o.mu.Lock()
	defer o.mu.Unlock()
	if fed == nil || o.oidc.flow != flow || flow.before != o.active || time.Since(flow.started) >= 2*time.Minute {
		refuseCallback(w, r)
		return
	}
	snap, ok := s.oidcRead(r.Context())
	if !ok || !snap.ready || flow.revision != snap.record.Revision || flow.binding != snap.binding ||
		r.Context().Err() != nil || !time.Now().Before(fed.expires) {
		refuseCallback(w, r)
		return
	}
	if flow.link {
		if flow.before.ctx.Err() != nil || flow.before.passwordHash != sha256.Sum256([]byte(snap.password)) || snap.record.Identity != "" {
			refuseCallback(w, r)
			return
		}
		o.oidc.pending = &oidcPending{token: oidcSecret(), flow: flow, fed: fed, expires: time.Now().Add(2 * time.Minute)}
	} else {
		if snap.record.Identity != s.identityRef(snap.binding, fed.subject) {
			refuseCallback(w, r)
			return
		}
		fed.revision = snap.record.Revision
		s.issueOIDCLocked(w, r, fed, snap.password)
	}
	w.Header().Set("Location", "/cases/")
	w.WriteHeader(http.StatusSeeOther)
}

func (s *Server) issueOIDCLocked(w http.ResponseWriter, r *http.Request, fed *workbenchOIDCSession, password string) {
	o := s.owner
	o.clearLocked()
	secret := oidcSecret()
	scope := hmac.New(sha256.New, s.jwtKey)
	scope.Write([]byte("omniforge/owner-scope/v1\x00" + o.pair.principal))
	ctx, cancel := context.WithDeadline(s.ctx, fed.expires)
	o.active = &ownerSession{id: uuid.NewString(), scope: hex.EncodeToString(scope.Sum(nil)), paired: true,
		secretHash: sha256.Sum256([]byte(secret)), passwordHash: sha256.Sum256([]byte(password)),
		expires: fed.expires, ctx: ctx, cancel: cancel, federated: fed}
	o.setCookie(w, r, secret)
}
