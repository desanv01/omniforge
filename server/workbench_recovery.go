package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	recoverySetting = "auth.workbench_recovery_v1"
	recoveryBase    = "/api/auth/recovery/"
	recoveryBudget  = 5
)

// All runtime state shares the same lock as the local password/session
// transition. A failed commit is reconciled only by a fresh process.
type workbenchRecovery struct {
	blocked    bool
	protection recoveryProtection
}

type recoveryEvent struct {
	At        time.Time `json:"at"`
	Action    string    `json:"action"`
	Revision  int64     `json:"revision"`
	Operation string    `json:"operation"`
}

// No raw passwords, Windows identifiers, codes or pairing material. The
// journal and the verifier change in the same row as the attempt budget.
type recoveryRecord struct {
	Revision int64           `json:"revision"`
	Enrolled int64           `json:"enrolled"`
	Password string          `json:"password_binding"`
	Verifier []byte          `json:"sealed_verifier,omitempty"`
	Failures int             `json:"failures"`
	Events   []recoveryEvent `json:"events"`
	MAC      string          `json:"mac"`
}

func (s *Server) recoveryTag(purpose string, values ...string) string {
	mac := hmac.New(sha256.New, s.jwtKey)
	fields := append([]string{"workbench-recovery-v1", s.owner.pair.principal, purpose}, values...)
	data, _ := json.Marshal(fields)
	mac.Write(data)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) recoveryMAC(record recoveryRecord) string {
	record.MAC = ""
	data, _ := json.Marshal(record)
	return s.recoveryTag("state", string(data))
}

func (s *Server) readRecovery(tx *sql.Tx) (recoveryRecord, string, error) {
	var rec recoveryRecord
	var raw string
	err := tx.QueryRow("SELECT value FROM settings WHERE key=$1", recoverySetting).Scan(&raw)
	if err == sql.ErrNoRows {
		return rec, "", nil
	}
	if err != nil || len(raw) > 32768 || json.Unmarshal([]byte(raw), &rec) != nil ||
		rec.Revision <= 0 || rec.Failures < 0 || rec.Failures > recoveryBudget ||
		len(rec.Events) == 0 || len(rec.Events) > 64 ||
		!hmac.Equal([]byte(rec.MAC), []byte(s.recoveryMAC(rec))) {
		return rec, "", errRecovery
	}
	return rec, raw, nil
}

func (s *Server) saveRecovery(tx *sql.Tx, rec recoveryRecord, previous string) error {
	rec.MAC = s.recoveryMAC(rec)
	raw, err := json.Marshal(rec)
	if err != nil || len(raw) > 32768 {
		return errRecovery
	}
	var result sql.Result
	if previous == "" {
		result, err = tx.Exec("INSERT INTO settings(key,value) VALUES ($1,$2) ON CONFLICT(key) DO NOTHING", recoverySetting, string(raw))
	} else {
		result, err = tx.Exec("UPDATE settings SET value=$1, updated_at=CURRENT_TIMESTAMP WHERE key=$2 AND value=$3", string(raw), recoverySetting, previous)
	}
	if err != nil {
		return errRecovery
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errRecovery
	}
	return nil
}

func (rec *recoveryRecord) note(action, operation string, now time.Time) {
	rec.Revision++
	rec.Events = append(rec.Events, recoveryEvent{now, action, rec.Revision, operation})
	if len(rec.Events) > 64 {
		rec.Events = rec.Events[len(rec.Events)-64:]
	}
}

func (rec *recoveryRecord) status(password string, now time.Time) (string, string) {
	if rec.Revision == 0 {
		return "unenrolled", ""
	}
	last := rec.Events[len(rec.Events)-1].At
	updated := last.Format(time.RFC3339)
	if now.Before(last) {
		return "unavailable", updated
	}
	if len(rec.Verifier) == 0 {
		return "consumed", updated
	}
	if rec.Password != password {
		return "stale", updated
	}
	if rec.Failures >= recoveryBudget {
		if now.Before(last.Add(15 * time.Minute)) {
			return "locked", updated
		}
		rec.Failures = 0
	}
	return "enrolled", updated
}

// Small, closed input schemas. Reject duplicate, case-aliased and trailing
// fields so neither permissions nor idempotency rely on decoder precedence.
func decodeRecovery(r *http.Request, fields map[string]any) bool {
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	keys := r.Header.Values("Idempotency-Key")
	if len(r.Header.Values("Content-Type")) != 1 || err != nil || typ != "application/json" ||
		len(keys) != 1 || !canonicalID(keys[0]) || r.ContentLength > 8192 {
		return false
	}
	d := json.NewDecoder(r.Body)
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return false
	}
	for d.More() {
		k, err := d.Token()
		key, ok := k.(string)
		if err != nil || !ok || fields[key] == nil || d.Decode(fields[key]) != nil {
			return false
		}
		delete(fields, key)
	}
	t, err := d.Token()
	return err == nil && t == json.Delim('}') && len(fields) == 0 && d.Decode(new(any)) == io.EOF
}

func (s *Server) serveWorkbenchRecovery(w http.ResponseWriter, r *http.Request) {
	fail := func() {
		writeErr(w, 503, "Local recovery unavailable. Check sign-in and recovery status before retrying.")
	}
	deny := func() { writeErr(w, 403, "Local recovery could not be verified.") }
	if !s.owner.workbench || r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	var current, factor, proof, replacement string
	revision := int64(-1)
	status := r.Method == "GET" && r.URL.Path == recoveryBase+"status"
	enroll := r.Method == "POST" && r.URL.Path == recoveryBase+"enroll"
	reset := r.Method == "POST" && r.URL.Path == recoveryBase+"reset"
	switch {
	case status:
		if len(r.Header.Values("Idempotency-Key")) != 0 {
			writeErr(w, 400, authErrBadRequest)
			return
		}
	case enroll:
		if !decodeRecovery(r, map[string]any{"current_password": &current, "expected_revision": &revision}) ||
			current == "" || len(current) > 72 || revision < 0 {
			writeErr(w, 400, authErrBadRequest)
			return
		}
	case reset:
		if !decodeRecovery(r, map[string]any{"factor": &factor, "proof": &proof, "new_password": &replacement}) ||
			len(factor) != 43 || len(proof) != 16 || len(replacement) < 12 || len(replacement) > 72 ||
			strings.TrimSpace(replacement) == "" {
			writeErr(w, 400, authErrBadRequest)
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	o := s.owner
	var session *ownerSession
	if !reset {
		session = s.authenticatedOwner(r)
		gens := r.Header.Values("X-OmniForge-Session")
		if session == nil || !session.paired || (enroll && session.federated != nil) || len(gens) != 1 || gens[0] != session.id {
			writeErr(w, 401, authErrUnauthorized)
			return
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	valid := func() bool {
		return r.Context().Err() == nil && o.pair.current(o.profile) &&
			(reset || o.active == session && session.ctx.Err() == nil && time.Now().Before(session.expires))
	}
	if o.recovery.blocked || !valid() {
		fail()
		return
	}
	user := o.recovery.protection
	if user == nil {
		user = windowsRecovery{}
	}
	tx, err := s.m.pg.BeginTx(r.Context(), nil)
	if err != nil {
		fail()
		return
	}
	defer tx.Rollback()
	var password string
	if tx.QueryRow("SELECT value FROM settings WHERE key=$1", authPassKey).Scan(&password) != nil || password == "" ||
		!reset && session.passwordHash != sha256.Sum256([]byte(password)) {
		fail()
		return
	}
	rec, previous, err := s.readRecovery(tx)
	if err != nil {
		fail()
		return
	}
	now := time.Now().UTC()
	binding := s.recoveryTag("password", password)
	state, updated := rec.status(binding, now)
	var verifier []byte
	if len(rec.Verifier) > 0 {
		verifier, err = user.protect("factor:"+rec.Password, rec.Verifier, false)
		if err != nil || len(verifier) != 43 {
			state = "unavailable"
		}
	}
	if status {
		if !valid() {
			fail()
			return
		}
		writeJSON(w, 200, map[string]any{"state": state, "revision": rec.Revision,
			"attempts_remaining": recoveryBudget - rec.Failures, "updated_at": updated})
		return
	}
	if state == "unavailable" {
		deny()
		return
	}
	key := s.recoveryTag("operation", r.Header.Get("Idempotency-Key"))
	for _, event := range rec.Events {
		if event.Operation == key {
			if reset {
				deny()
			} else {
				writeErr(w, 409, "Refresh recovery status before rotating the factor.")
			}
			return
		}
	}
	// Compare and lock the actual login verifier, including across process
	// boundaries. The second compare in saveRecovery protects the whole journal.
	lock, err := tx.Exec("UPDATE settings SET value=value WHERE key=$1 AND value=$2", authPassKey, password)
	if err != nil {
		fail()
		return
	}
	if n, err := lock.RowsAffected(); err != nil || n != 1 || !valid() {
		fail()
		return
	}
	recovered := false
	if enroll {
		if revision != rec.Revision {
			writeErr(w, 409, "Refresh recovery status before rotating the factor.")
			return
		}
		if bcrypt.CompareHashAndPassword([]byte(password), []byte(current)) != nil {
			writeErr(w, 401, authErrCurrentPasswordWrong)
			return
		}
		var random [32]byte
		rand.Read(random[:])
		factor = base64.RawURLEncoding.EncodeToString(random[:])
		clear(random[:])
		rec.Verifier, err = user.protect("factor:"+binding, []byte(s.recoveryTag("verify", factor)), true)
		if err != nil || len(rec.Verifier) == 0 {
			fail()
			return
		}
		rec.Enrolled, rec.Password, rec.Failures = now.UnixMilli(), binding, 0
		rec.note("enroll", key, now)
	} else {
		if state != "enrolled" {
			deny()
			return
		}
		recovered = validWorkbenchProof(o, user, proof, rec.Enrolled, now) &&
			hmac.Equal(verifier, []byte(s.recoveryTag("verify", factor)))
		if !recovered {
			rec.Failures++
			rec.note("denied", key, now)
		} else {
			hash, err := bcrypt.GenerateFromPassword([]byte(replacement), bcrypt.DefaultCost)
			if err != nil {
				fail()
				return
			}
			result, err := tx.Exec("UPDATE settings SET value=$1, updated_at=CURRENT_TIMESTAMP WHERE key=$2 AND value=$3", string(hash), authPassKey, password)
			if err != nil {
				fail()
				return
			}
			if n, err := result.RowsAffected(); err != nil || n != 1 {
				fail()
				return
			}
			rec.Password, rec.Verifier, rec.Failures = "", nil, 0
			rec.note("consumed", key, now)
		}
	}
	if s.saveRecovery(tx, rec, previous) != nil || !valid() ||
		recovered && !validWorkbenchProof(o, user, proof, rec.Enrolled, time.Now()) {
		fail()
		return
	}
	if recovered {
		o.clearLocked()
		o.setCookie(w, r, "")
	}
	if tx.Commit() != nil {
		o.recovery.blocked = true
		o.clearLocked()
		fail()
		return
	}
	switch {
	case recovered:
		writeJSON(w, 200, map[string]bool{"ok": true})
	case enroll && valid():
		writeJSON(w, 200, map[string]any{"factor": factor, "revision": rec.Revision})
	case enroll:
		fail()
	default:
		deny()
	}
}
