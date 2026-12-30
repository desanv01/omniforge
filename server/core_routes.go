package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

// Match the request-local labels from workbench/measure.py. No free-form
// descriptions, identifiers, raw queries or multiple headers cross this proxy.
var workbenchDuration = regexp.MustCompile(`^(core|sql|dispatch|admission|owner|projection|checkout|workspace|workspace_final|workspace_queue|owner_final|storage|health_queue|health_db|health_folders|free_space|proof|history_queue|history|history_connect|history_query|status_queue|status_projection|metadata|range_grant|range_file|range_digest|range_final|exposure|sql_scope|sql_principal|sql_schema|sql_grant|sql_exposure|sql_other);dur=[0-9]{1,9}\.[0-9]{2}$`)
var workbenchCount = regexp.MustCompile(`^queries;desc="[0-9]{1,9}"$`)

func workbenchTiming(header http.Header) string {
	values := header.Values("Server-Timing")
	if len(values) != 1 || len(values[0]) > 1536 {
		return ""
	}
	fields := strings.Split(values[0], ", ")
	if len(fields) < 3 || !workbenchCount.MatchString(fields[len(fields)-1]) {
		return ""
	}
	seen := make(map[string]bool)
	for _, field := range fields[:len(fields)-1] {
		label, _, _ := strings.Cut(field, ";")
		if seen[label] || !workbenchDuration.MatchString(field) {
			return ""
		}
		seen[label] = true
	}
	if !seen["core"] || !seen["sql"] {
		return ""
	}
	return values[0]
}

func defensePage(value string) bool {
	n, err := strconv.Atoi(value)
	return err == nil && n > 0 && n <= 82 && strconv.Itoa(n) == value
}

func defenseRevision(value string) bool {
	n, err := strconv.Atoi(value)
	return err == nil && n > 0 && n <= 256 && strconv.Itoa(n) == value
}

func validOperationKey(r *http.Request) bool {
	keys := r.Header.Values("Idempotency-Key")
	if r.Method == http.MethodGet && !strings.HasSuffix(r.URL.Path, "/note-receipt") {
		return len(keys) == 0
	}
	if len(keys) != 1 || len(keys[0]) == 0 || len(keys[0]) > 128 {
		return false
	}
	for _, c := range keys[0] {
		if c < '!' || c > '~' {
			return false
		}
	}
	return true
}

// Keep local failures compatible with the core ErrorEnvelope contract.
func coreError(w http.ResponseWriter, status int, code, category, message string) {
	id := uuid.NewString()
	w.Header().Set("X-Request-ID", id)
	writeJSON(w, status, map[string]any{
		"schema_version": 1, "request_id": id, "code": code, "category": category, "message": message,
		"retryable": false, "details": map[string]string{}, "evidence_refs": []string{},
	})
}

func (s *Server) coreRoutes() http.Handler {
	mux := http.NewServeMux()
	register := func(pattern string, query ...string) {
		checkKey := strings.HasSuffix(pattern, "/note-receipt") || strings.Contains(pattern, "/review/") || strings.Contains(pattern, "/workbench/")
		bounded := pattern == "GET /api/v1/cases/switch" || checkKey || strings.Contains(pattern, "/defense/")
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(pattern, "{id}") && !canonicalID(r.PathValue("id")) ||
				strings.Contains(pattern, "{comparison}") && !canonicalID(r.PathValue("comparison")) ||
				strings.Contains(pattern, "{record}") && !canonicalID(r.PathValue("record")) ||
				strings.Contains(pattern, "{revision}") && !defenseRevision(r.PathValue("revision")) ||
				strings.Contains(pattern, "{page}") && !defensePage(r.PathValue("page")) ||
				strings.Contains(pattern, "{filename}") && !defenseReportName(r.PathValue("filename")) {
				coreError(w, 422, "invalid_request", "validation", "Invalid record ID")
				return
			}
			params, err := url.ParseQuery(r.URL.RawQuery)
			if err != nil || !permittedCoreQuery(params, query) || bounded && (r.URL.RawQuery != "" || r.URL.ForceQuery) {
				coreError(w, 422, "invalid_request", "validation", "Invalid query")
				return
			}
			if checkKey && !validOperationKey(r) {
				coreError(w, 400, "invalid_request", "validation", "Invalid Idempotency-Key")
				return
			}
			s.forwardCore(w, r, params, bounded)
		})
	}
	register("GET /api/v1/system/health")
	register("GET /api/v1/capabilities")
	register("GET /api/v1/cases", "limit", "cursor")
	register("POST /api/v1/cases")
	register("GET /api/v1/cases/{id}")
	register("GET /api/v1/cases/{id}/artifacts", "limit", "cursor")
	register("POST /api/v1/cases/{id}/artifacts", "expected_revision", "captured_at")
	register("GET /api/v1/artifacts/{id}")
	register("GET /api/v1/artifacts/{id}/ranges", "start_byte", "end_byte")
	register("POST /api/v1/cases/{id}/evidence/search")
	register("GET /api/v1/cases/{id}/notes")
	register("POST /api/v1/cases/{id}/notes")
	register("GET /api/v1/cases/{id}/package", "expected_revision")
	register("GET /api/v1/cases/{id}/report.md", "expected_revision")
	register("POST /api/v1/cases/restore/preview")
	register("POST /api/v1/cases/restore")
	if s.owner.defense {
		if s.owner.workbench {
			register("GET /api/v1/cases/{id}/note-receipt")
			register("GET /api/v1/cases/switch")
			register("GET " + workbenchStatusPath)
			register("GET /api/v1/workbench/unsettled")
			register("GET /api/v1/workbench/diagnostics")
			register("GET /api/v1/workbench/release")
			register("POST /api/v1/workbench/support-bundle/preview")
			register("POST /api/v1/workbench/support-bundle/download")
			register("POST /api/v1/cases/{id}/workbench/work")
		}
		if s.owner.review {
			const links = "/api/v1/cases/{id}/review/links"
			register("GET " + links)
			register("GET /api/v1/cases/{id}/review/relationships")
			register("GET " + links + "/{record}")
			register("POST " + links)
			register("POST /api/v1/cases/{id}/review/work")
		}
		register("GET /api/v1/cases/{id}/recovery-review", "expected_revision")
		register("GET /api/v1/cases/{id}/recovery-package", "expected_revision")
		const root = "/api/v1/cases/{id}/defense/"
		register("GET " + root + "overview")
		register("GET " + root + "comparisons/{comparison}")
		register("POST " + root + "comparisons")
		register("POST " + root + "comparisons/{comparison}/decisions")
		register("POST " + root + "comparisons/{comparison}/rerun")
		register("POST " + root + "selections/preview")
		register("GET " + root + "reports/{filename}")
		for _, endpoint := range []string{"scenarios", "scenarios/{record}", "library", "library/{record}",
			"library/{record}/versions/{revision}", "operations", "operations/{record}",
			"operations/{record}/result", "operation-pages/{page}", "windows", "windows/{record}",
			"sources/activity", "sources/{record}", "sources/{record}/result"} {
			register("GET " + root + endpoint)
		}
		for _, endpoint := range []string{
			"advisories/import", "advisories/list", "advisories/item", "advisories/review",
			"scenarios", "scenarios/{record}/revisions", "scenarios/{record}/reviews",
			"library", "library/exclusions", "library/{record}/revisions", "library/{record}/restore", "library/{record}/replay",
			"analyses/preview", "analyses/unknowns", "analyses/numeric", "analyses/suggest",
			"operations", "operations/{record}/steps",
			"analyses/check-aggregate", "analyses/check-sigma", "case-report", "windows", "windows/compare",
			"sources/preview", "sources/{record}/approve", "sources/{record}/control",
		} {
			register("POST " + root + endpoint)
		}
	} else if personalInvestigations() {
		register("GET /api/v1/ai/status")
		register("POST /api/v1/ai/previews")
		register("POST /api/v1/ai/previews/{id}/approve")
		register("GET /api/v1/ai/threads", "case_id")
		register("GET /api/v1/ai/threads/{id}")
		register("POST /api/v1/ai/threads/{id}/edit")
		register("GET /api/v1/ai/operations/{id}")
		register("GET /api/v1/ai/operations/{id}/events", "after")
		register("GET /api/v1/ai/operations/{id}/report.md")
		for _, action := range []string{"pause", "cancel", "review", "promote", "reconcile"} {
			register("POST /api/v1/ai/operations/{id}/" + action)
		}
		register("GET /api/v1/cases/{id}/investigation-package", "expected_revision")
		register("GET /api/v1/ai/sets", "case_id")
		register("POST /api/v1/ai/sets")
		register("POST /api/v1/ai/sets/{id}/remove")
		register("GET /api/v1/ai/memory", "case_id")
		register("POST /api/v1/ai/memory")
		register("POST /api/v1/ai/memory/{id}/remove")
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			coreError(w, 405, "method_not_allowed", "method_not_allowed", "Method not allowed")
			return
		}
		// Never clean, redirect or forward ambiguous encoded paths.
		if r.URL.RawPath != "" || path.Clean(r.URL.Path) != r.URL.Path {
			coreError(w, 404, "not_found", "not_found", "Resource not found")
			return
		}
		if _, pattern := mux.Handler(r); pattern == "" {
			coreError(w, 404, "not_found", "not_found", "Resource not found")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func permittedCoreQuery(params url.Values, allowed []string) bool {
	for name, values := range params {
		if !slices.Contains(allowed, name) || len(values) != 1 || len(values[0]) > 128 {
			return false
		}
	}
	return true
}

const (
	workbenchStatusPath  = "/api/v1/workbench/status"
	workbenchStatusLimit = 64 << 10
	defenseRequestLimit  = 2 << 20
	defenseResponseLimit = 16 << 20
	recoveryPackageLimit = 128 << 20
)

func (s *Server) forwardCore(w http.ResponseWriter, r *http.Request, params url.Values, bounded bool) {
	session := r.Context().Value(ownerSessionKey{}).(*ownerSession)
	pair := s.owner.pair
	if !session.paired || pair == nil {
		coreError(w, 503, "pairing_required", "unsupported", "Core pairing is required")
		return
	}
	if r.Method == http.MethodGet && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		coreError(w, 400, "invalid_request", "validation", "Unexpected request body")
		return
	}
	var body io.Reader = r.Body
	size := r.ContentLength
	if bounded && r.Method == http.MethodPost {
		// Reject an oversized chunked body before sending even its prefix.
		limit := defenseRequestLimit
		if s.owner.review && strings.HasSuffix(r.URL.Path, "/review/work") {
			limit = 14 << 20
		}
		if size > int64(limit) {
			coreError(w, 413, "payload_too_large", "validation", "Request too large")
			return
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
		if len(data) > limit {
			coreError(w, 413, "payload_too_large", "validation", "Request too large")
			return
		}
		if err != nil || size >= 0 && int64(len(data)) != size {
			coreError(w, 400, "invalid_request", "validation", "Invalid request body")
			return
		}
		body, size = bytes.NewReader(data), int64(len(data))
		if s.authenticatedOwner(r) != session {
			coreError(w, 401, "session_changed", "unauthenticated", "Refresh the application session")
			return
		}
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, pair.base+r.URL.Path, body)
	if err != nil {
		coreError(w, 400, "invalid_request", "validation", "Invalid request")
		return
	}
	req.URL.RawQuery = params.Encode()
	req.ContentLength = size
	// Construct the outgoing headers from scratch. Cookies, proxy/forwarding
	// metadata and caller-supplied credentials never cross this boundary.
	for _, key := range []string{"Content-Type", "Idempotency-Key", "X-OmniForge-Package-SHA256"} {
		if values := r.Header.Values(key); len(values) == 1 {
			req.Header.Set(key, values[0])
		} else if len(values) > 1 {
			coreError(w, 400, "invalid_request", "validation", "Duplicate request header")
			return
		}
	}
	req.Header.Set("Authorization", "Bearer "+pair.token)
	req.Header.Set("X-OmniForge-Principal", pair.principal)
	if s.owner.defense || personalInvestigations() {
		req.Header.Set("X-OmniForge-Owner-Binding", sessionBinding(session))
	}
	if s.owner.workbench && strings.HasSuffix(r.URL.Path, "/workbench/work") {
		req.Header.Set("X-OmniForge-Workbench-Origin", "http://"+r.Host)
	}
	resp, err := pair.client.Do(req)
	if err != nil {
		coreError(w, 503, "core_unavailable", "storage", "Core unavailable")
		return
	}
	defer resp.Body.Close()
	if (resp.StatusCode >= 300 && resp.StatusCode < 400) || resp.StatusCode < 200 ||
		resp.Header.Get("Content-Encoding") != "" {
		coreError(w, 502, "core_response_rejected", "internal", "Unexpected core response")
		return
	}
	var source io.Reader = resp.Body
	if resp.StatusCode == http.StatusUnauthorized {
		s.owner.revoke(session)
		coreError(w, 401, "authentication_required", "unauthenticated", "Core authentication failed")
		return
	}
	if resp.StatusCode == http.StatusForbidden {
		// Principal mismatch retires this generation. An ordinary grant
		// denial must leave unrelated cases and the historical reader usable.
		data, err := io.ReadAll(io.LimitReader(resp.Body, 8193))
		var problem struct{ Code string }
		if err != nil || len(data) > 8192 || json.Unmarshal(data, &problem) != nil {
			coreError(w, 502, "core_response_rejected", "internal", "Unexpected core response")
			return
		}
		if problem.Code == "pairing_mismatch" {
			s.owner.revoke(session)
			coreError(w, 403, "pairing_mismatch", "forbidden", "Core pairing does not match")
			return
		}
		source = bytes.NewReader(data)
	}
	recovery := s.owner.defense && strings.HasSuffix(r.URL.Path, "/recovery-package")
	if bounded || recovery || s.owner.workbench {
		limit := int64(defenseResponseLimit)
		if strings.HasPrefix(r.URL.Path, "/api/v1/workbench/") {
			limit = workbenchStatusLimit
		}
		if s.owner.review && (strings.HasSuffix(r.URL.Path, "/review/work") || strings.HasSuffix(r.URL.Path, "/review/relationships")) {
			limit = 20 << 20
		}
		if recovery || (s.owner.workbench && !bounded) {
			limit = recoveryPackageLimit
		}
		// A bounded result lets us check the generation after receiving the
		// complete response, before releasing any rows or download headers.
		data, err := io.ReadAll(io.LimitReader(source, limit+1))
		if err != nil || int64(len(data)) > limit ||
			resp.ContentLength >= 0 && int64(len(data)) != resp.ContentLength {
			coreError(w, 502, "core_response_rejected", "internal", "Unexpected core response")
			return
		}
		source = bytes.NewReader(data)
	}
	if session.ctx.Err() != nil || !pair.current(s.owner.profile) ||
		s.owner.defense && s.authenticatedOwner(r) != session {
		s.owner.revoke(session)
		coreError(w, 401, "authentication_required", "unauthenticated", authErrUnauthorized)
		return
	}
	for _, key := range []string{"Content-Type", "Content-Length", "Content-Disposition", "X-Request-ID",
		"X-Artifact-SHA256", "X-Start-Byte", "X-End-Byte", "X-Total-Bytes", "X-OmniForge-Package-SHA256"} {
		if value := resp.Header.Get(key); value != "" {
			w.Header().Set(key, value)
		}
	}
	if s.owner.workbench && resp.StatusCode == http.StatusOK {
		if timing := workbenchTiming(resp.Header); timing != "" {
			w.Header().Set("Server-Timing", timing)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, source); err != nil {
		// A truncated stream must never be presented as a complete download.
		panic(http.ErrAbortHandler)
	}
}
