package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/google/uuid"
)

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
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(pattern, "{id}") && !canonicalID(r.PathValue("id")) {
				coreError(w, 422, "invalid_request", "validation", "Invalid record ID")
				return
			}
			params, err := url.ParseQuery(r.URL.RawQuery)
			if err != nil || !permittedCoreQuery(params, query) {
				coreError(w, 422, "invalid_request", "validation", "Invalid query")
				return
			}
			s.forwardCore(w, r, params)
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
	if personalInvestigations() {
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

func (s *Server) forwardCore(w http.ResponseWriter, r *http.Request, params url.Values) {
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
	req, err := http.NewRequestWithContext(r.Context(), r.Method, pair.base+r.URL.Path, r.Body)
	if err != nil {
		coreError(w, 400, "invalid_request", "validation", "Invalid request")
		return
	}
	req.URL.RawQuery = params.Encode()
	req.ContentLength = r.ContentLength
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
	if personalInvestigations() {
		req.Header.Set("X-OmniForge-Owner-Binding", sessionBinding(session))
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
	if session.ctx.Err() != nil || !pair.current(s.owner.profile) {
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
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, source); err != nil {
		// A truncated stream must never be presented as a complete download.
		panic(http.ErrAbortHandler)
	}
}
