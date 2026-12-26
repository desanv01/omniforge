package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Synthetic stand-in only. Exercise identity and domain separation on all
// platforms without reading the actual Windows identity or invoking DPAPI.
type fixtureRecoveryUser string

func (id fixtureRecoveryUser) protect(domain string, data []byte, seal bool) ([]byte, error) {
	tag := sha256.Sum256([]byte(string(id) + domain))
	if seal {
		return append(tag[:], data...), nil
	}
	if !bytes.HasPrefix(data, tag[:]) {
		return nil, errRecovery
	}
	return data[len(tag):], nil
}

type recoveryFixture struct {
	s      *Server
	h      http.Handler
	cookie *http.Cookie
	meta   map[string]any
}

func newRecoveryFixture(t *testing.T) recoveryFixture {
	t.Helper()
	s := workbenchFixture(t)
	s.owner.recovery.protection = fixtureRecoveryUser("synthetic-owner")
	h := s.Handler()
	c, meta := offlineSignIn(t, h, s.owner.cookieName())
	return recoveryFixture{s, h, c, meta}
}

func (f recoveryFixture) request(path, body string) *http.Request {
	if path == "status" {
		return generationRequest("GET", recoveryBase+path, "", f.cookie, f.meta)
	}
	r := ownerRequest("POST", recoveryBase+path, body, nil)
	if path == "enroll" {
		r = generationRequest("POST", recoveryBase+path, body, f.cookie, f.meta)
	}
	r.Header.Set("Idempotency-Key", uuid.NewString())
	return r
}

func (f recoveryFixture) status(t *testing.T, expected string, revision int) {
	t.Helper()
	w := serveOwner(t, f.h, f.request("status", ""), 200)
	var status struct {
		State    string
		Revision int
	}
	if json.Unmarshal(w.Body.Bytes(), &status) != nil || status.State != expected || status.Revision != revision {
		t.Fatalf("unexpected recovery status %s at revision %d", status.State, status.Revision)
	}
}

func (f recoveryFixture) enroll(t *testing.T, revision int) string {
	t.Helper()
	body := fmt.Sprintf(`{"current_password":"test-local-only","expected_revision":%d}`, revision)
	r := f.request("enroll", body)
	w := serveOwner(t, f.h, r, 200)
	var result struct {
		Factor   string
		Revision int
	}
	if json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Factor) != 43 || result.Revision != revision+1 {
		t.Fatal("missing recovery factor")
	}
	replay := f.request("enroll", body)
	replay.Header.Set("Idempotency-Key", r.Header.Get("Idempotency-Key"))
	serveOwner(t, f.h, replay, 409)
	return result.Factor
}

func (f recoveryFixture) proof(t *testing.T, when time.Time) string {
	t.Helper()
	o := f.s.owner
	proof, err := issueWorkbenchProof(o.profile, o.pair, o.recovery.protection, when)
	if err != nil || len(proof) != 16 {
		t.Fatal("proof not issued")
	}
	return proof
}

func (f recoveryFixture) reset(factor, proof string) *http.Request {
	return f.request("reset", fmt.Sprintf(`{"factor":%q,"proof":%q,"new_password":"synthetic-new-password"}`, factor, proof))
}

func TestWorkbenchRecoveryRestartRotationAndRevocation(t *testing.T) {
	f := newRecoveryFixture(t)
	f.status(t, "unenrolled", 0)
	old := f.enroll(t, 0)
	next := f.enroll(t, 1)
	if old == next {
		t.Fatal("rotation reused factor")
	}
	f.status(t, "enrolled", 2)
	proof := f.proof(t, time.Now())
	serveOwner(t, f.h, f.reset(old, proof), 403)
	f.status(t, "enrolled", 3)
	// New owner session registry, new pairing bytes, same synthetic owner,
	// installation key and history DB. The native proof cannot cross restarts.
	o := f.s.owner
	if err := os.WriteFile(o.profile, append(pairingBytes(o.profile), '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	f.s.owner = newOwnerSessions(o.profile)
	f.s.owner.recovery.protection = o.recovery.protection
	f.h = f.s.Handler()
	serveOwner(t, f.h, f.request("status", ""), 401)
	serveOwner(t, f.h, f.reset(next, proof), 403)
	login := serveOwner(t, f.h, ownerRequest("POST", "/api/auth/login", testLogin, nil), 200)
	f.cookie = login.Result().Cookies()[0]
	if json.Unmarshal(login.Body.Bytes(), &f.meta) != nil {
		t.Fatal("failed to read sign-in")
	}
	f.status(t, "enrolled", 4)
	proof = f.proof(t, time.Now())
	w := serveOwner(t, f.h, f.reset(next, proof), 200)
	if cookies := w.Result().Cookies(); len(cookies) != 1 || cookies[0].Name != f.s.owner.cookieName() || cookies[0].MaxAge >= 0 {
		t.Fatal("recovery did not retire cookie")
	}
	serveOwner(t, f.h, f.request("status", ""), 401)
	serveOwner(t, f.h, f.reset(next, proof), 403)
	serveOwner(t, f.h, ownerRequest("POST", "/api/auth/login", testLogin, nil), 401)
	login = serveOwner(t, f.h, ownerRequest("POST", "/api/auth/login", strings.Replace(testLogin, "test-local-only", "synthetic-new-password", 1), nil), 200)
	f.cookie = login.Result().Cookies()[0]
	if json.Unmarshal(login.Body.Bytes(), &f.meta) != nil {
		t.Fatal("failed to read sign-in")
	}
	f.status(t, "consumed", 5)
	raw, ok, err := f.s.m.pg.GetSetting(recoverySetting)
	if err != nil || !ok || !strings.Contains(raw, "consumed") || !strings.Contains(raw, "denied") {
		t.Fatal("missing recovery journal")
	}
	for _, secret := range []string{old, next, proof, "synthetic-new-password", "test-local-only", "synthetic-owner", testPairToken} {
		if strings.Contains(raw, secret) || strings.Contains(w.Body.String(), secret) {
			t.Fatal("recovery leaked material")
		}
	}
}

func TestWorkbenchRecoveryRequiresLocalProof(t *testing.T) {
	f := newRecoveryFixture(t)
	factor := f.enroll(t, 0)
	proof := f.proof(t, time.Now())
	f.s.owner.recovery.protection = fixtureRecoveryUser("different")
	f.status(t, "unavailable", 1)
	serveOwner(t, f.h, f.reset(factor, proof), 403)
	f.s.owner.recovery.protection = fixtureRecoveryUser("synthetic-owner")
	if err := os.Remove(filepath.Join(filepath.Dir(f.s.owner.profile), proofFileName)); err != nil {
		t.Fatal(err)
	}
	serveOwner(t, f.h, f.reset(factor, proof), 403)
	expired := f.proof(t, time.Now().Add(-3*time.Minute))
	serveOwner(t, f.h, f.reset(factor, expired), 403)
	proof = f.proof(t, time.Now())
	for i := 0; i < recoveryBudget-2; i++ {
		serveOwner(t, f.h, f.reset(factor, strings.Repeat("X", 16)), 403)
	}
	f.status(t, "locked", 1+recoveryBudget)
	serveOwner(t, f.h, f.reset(factor, proof), 403)
	f.status(t, "locked", 1+recoveryBudget)
}

func TestWorkbenchRecoveryRequiresCurrentOwner(t *testing.T) {
	f := newRecoveryFixture(t)
	const body = `{"current_password":"test-local-only","expected_revision":0}`
	r := f.request("enroll", body)
	r.Header.Del("Cookie")
	serveOwner(t, f.h, r, 401)
	r = f.request("enroll", body)
	r.Header.Set("X-OmniForge-Session", "stale")
	serveOwner(t, f.h, r, 401)
	r = f.request("enroll", body)
	r.Header.Del("Idempotency-Key")
	serveOwner(t, f.h, r, 400)
	r = f.request("enroll", body)
	r.Header.Set("Origin", "http://127.0.0.1:8817")
	serveOwner(t, f.h, r, 403)
	serveOwner(t, f.h, f.request("enroll", strings.Replace(body, "test-local-only", "wrong", 1)), 401)
	for _, invalid := range []string{body + "{}", body[:len(body)-1] + `,"current_password":"wrong"}`, strings.Replace(body, ":0", ":null", 1)} {
		serveOwner(t, f.h, f.request("enroll", invalid), 400)
	}
	factor := f.enroll(t, 0)
	proof := f.proof(t, time.Now())
	f.s.owner.active.expires = time.Now().Add(-time.Minute)
	serveOwner(t, f.h, f.request("status", ""), 401)
	serveOwner(t, f.h, f.request("enroll", body), 401)
	// Even an expired session cannot change the reset authority. A distinct
	// password change permanently invalidates the old factor.
	if _, err := f.s.m.pg.Exec("UPDATE settings SET value='changed' WHERE key=$1", authPassKey); err != nil {
		t.Fatal(err)
	}
	serveOwner(t, f.h, f.reset(factor, proof), 403)
}

func TestWorkbenchRecoveryAtomicInterruptionAndRace(t *testing.T) {
	f := newRecoveryFixture(t)
	factor := f.enroll(t, 0)
	proof := f.proof(t, time.Now())
	_, err := f.s.m.pg.Exec(`CREATE TRIGGER interrupt_write BEFORE UPDATE ON settings
		WHEN OLD.key='auth.workbench_recovery_v1' BEGIN SELECT RAISE(ABORT, 'interrupted'); END`)
	if err != nil {
		t.Fatal(err)
	}
	serveOwner(t, f.h, f.reset(factor, proof), 503)
	f.status(t, "enrolled", 1)
	if _, err := f.s.m.pg.Exec("DROP TRIGGER interrupt_write"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			f.h.ServeHTTP(w, f.reset(factor, proof))
			results <- w.Code
		}()
	}
	wg.Wait()
	a, b := <-results, <-results
	if !((a == 200 && b == 403) || (b == 200 && a == 403)) {
		t.Fatalf("unexpected concurrent outcomes %d, %d", a, b)
	}
}

func TestWorkbenchRecoveryUncertainOrCorruptState(t *testing.T) {
	f := newRecoveryFixture(t)
	factor := f.enroll(t, 0)
	proof := f.proof(t, time.Now())
	f.s.owner.recovery.blocked = true
	serveOwner(t, f.h, f.reset(factor, proof), 503)
	serveOwner(t, f.h, f.request("status", ""), 503)
	f.s.owner.recovery.blocked = false
	if _, err := f.s.m.pg.Exec("UPDATE settings SET value='{}' WHERE key=$1", recoverySetting); err != nil {
		t.Fatal(err)
	}
	serveOwner(t, f.h, f.reset(factor, proof), 503)
	serveOwner(t, f.h, f.request("status", ""), 503)
	serveOwner(t, f.h, ownerRequest("POST", "/api/auth/login", testLogin, nil), 200)
}

func TestWorkbenchRecoveryEarlierEditionsHaveNoRoutes(t *testing.T) {
	for _, review := range []bool{false, true} {
		s := offlineFixture(t, review)
		h := s.Handler()
		c, meta := offlineSignIn(t, h, s.owner.cookieName())
		serveOwner(t, h, generationRequest("GET", recoveryBase+"status", "", c, meta), 404)
		for _, path := range []string{"enroll", "reset"} {
			serveOwner(t, h, generationRequest("POST", recoveryBase+path, "{}", c, meta), 404)
		}
	}
}
