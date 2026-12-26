package server

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// A malformed attempt to select this edition must never start the stand-alone
// app, or the investigation edition with its separately approved provider.
func defenseRequested() bool {
	_, requested := os.LookupEnv("OMNIFORGE_DEFENSE")
	_, review := os.LookupEnv("OMNIFORGE_REVIEW")
	_, workbench := os.LookupEnv("OMNIFORGE_WORKBENCH")
	return requested || review || workbench
}

func defenseProfile() bool {
	_, investigations := os.LookupEnv("OMNIFORGE_INVESTIGATIONS")
	review, requested := os.LookupEnv("OMNIFORGE_REVIEW")
	workbench, selected := os.LookupEnv("OMNIFORGE_WORKBENCH")
	_, historyOnly := os.LookupEnv("OMNIFORGE_DEFENSE_HISTORY_ONLY")
	if os.Getenv("OMNIFORGE_DEFENSE") != "1" || investigations {
		return false
	}
	if selected {
		return workbench == "1" && !requested && !historyOnly
	}
	return !requested || review == "1" && !historyOnly
}

func defensePairingAllowed(file string, pair *corePairing) bool {
	history, requested := os.LookupEnv("OMNIFORGE_DEFENSE_HISTORY_ONLY")
	if !requested {
		return pair != nil
	}
	// Recovery explicitly starts without a core. Do not silently downgrade
	// a damaged pairing, or use one that was left in a recovery directory.
	if history != "1" || pair != nil || !filepath.IsAbs(file) || filepath.Clean(file) != file {
		return false
	}
	_, err := os.Lstat(file)
	return os.IsNotExist(err)
}

func defenseHistoryDSN() bool {
	u, err := url.Parse(os.Getenv("ARTEX_PG_DSN"))
	if err != nil || u.Scheme != "postgresql" || u.Hostname() != "127.0.0.1" || u.User.Username() == "" ||
		u.Path == "" || u.Path == "/" || u.Fragment != "" || u.RawQuery != "sslmode=disable" {
		return false
	}
	n, err := strconv.ParseUint(u.Port(), 10, 16)
	return err == nil && n != 0 && strconv.Itoa(int(n)) == u.Port()
}

// ValidDefenseLaunch runs before updater bootstrap, history initialization or
// listener creation. The owner launcher supplies the pairing and database.
func ValidDefenseLaunch(addr, proxy string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" || proxy != "" || !defenseProfile() {
		return false
	}
	if os.Getenv("OMNIFORGE_REVIEW") == "1" && (port == "8787" || port == "8797" || port == "8807") {
		return false
	}
	if os.Getenv("OMNIFORGE_WORKBENCH") == "1" {
		switch port {
		case "8787", "8788", "8797", "8798", "8807", "8808", "8817", "8818":
			return false
		}
	}
	n, err := strconv.ParseUint(port, 10, 16)
	file := os.Getenv("OMNIFORGE_CORE_PAIRING_FILE")
	return err == nil && n >= 1024 && strconv.Itoa(int(n)) == port &&
		defenseHistoryDSN() && defensePairingAllowed(file, loadCorePairing(file))
}

func defenseReportName(name string) bool {
	id, ok := strings.CutSuffix(name, ".md")
	return ok && canonicalID(id)
}

// This mux never mounts the general server. Some legacy GET endpoints (for
// example the range bridge and update check) have network side effects.
func (s *Server) defenseHistoryRoutes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/auth/status", s.authStatus)
	mux.HandleFunc("GET /api/auth/session", s.ownerSession)
	mux.HandleFunc("POST /api/auth/init", s.authInit)
	mux.HandleFunc("POST /api/auth/login", s.authLogin)
	mux.HandleFunc("POST /api/auth/logout", s.ownerLogout)
	mux.HandleFunc("POST /api/auth/change-password", s.authChangePassword)

	read := func(route string, handler http.HandlerFunc) {
		mux.HandleFunc("GET /api/"+route, func(w http.ResponseWriter, r *http.Request) {
			for _, key := range []string{"id", "runID", "executionID", "investigationID"} {
				if value := r.PathValue(key); value != "" {
					id, err := strconv.ParseInt(value, 10, 64)
					if err != nil || id <= 0 || strconv.FormatInt(id, 10) != value {
						coreError(w, 422, "invalid_request", "validation", "Invalid historical ID")
						return
					}
				}
			}
			handler(&historyResponse{ResponseWriter: w, server: s, request: r}, r)
		})
	}
	const cases = "defensive/cases"
	read(cases, s.listDefensiveCases)
	read(cases+"/{id}", s.getDefensiveCase)
	read(cases+"/{id}/export", s.exportDefensiveCase)
	read(cases+"/{id}/runs", s.listDefensiveCaseRuns)
	read(cases+"/{id}/runs/{runID}", s.getDefensiveCaseRun)
	read(cases+"/{id}/runs/{runID}/export", s.exportDefensiveCaseRun)
	read("closed-loop/iterations", s.listClosedLoopIterations)
	read("closed-loop/iterations/{id}", s.getClosedLoopIteration)
	read("closed-loop/iterations/{id}/export", s.exportClosedLoopIteration)
	read("closed-loop/live-cycles", s.listClosedLoopLive)
	read("closed-loop/live-cycles/{id}", s.getClosedLoopLive)
	read("closed-loop/live-cycles/{id}/export", s.exportClosedLoopLive)
	read("purple/overview", s.purpleOverview)
	read("purple/sources", s.listSecuritySources)
	read("assets", s.listAssets)
	read("assets/counts", s.assetCounts)
	const findings = "exploration/findings"
	read(findings, s.findings)
	read(findings+"/groups", s.findingGroups)
	read(findings+"/asset-tree", s.findingAssetTree)
	read(findings+"/stats", s.findingStats)
	read(findings+"/export", s.findingsExport)
	read(findings+"/retests/active", s.listActiveFindingRetests)
	read(findings+"/{id}", s.getFinding)
	read(findings+"/{id}/retests", s.listFindingRetests)
	const purple = findings + "/{id}/defense"
	read(purple, s.getFindingDefense)
	read(purple+"/executions", s.listDefenseExecutions)
	read(purple+"/executions/compare", s.compareDefenseExecutions)
	read(purple+"/executions/{executionID}/export", s.exportDefenseExecution)
	read(purple+"/replays", s.listFindingDefenseReplays)
	read(purple+"/replays/{runID}/export", s.exportFindingDefenseReplay)
	const investigations = findings + "/{id}/investigations"
	read(investigations, s.listFindingInvestigations)
	read(investigations+"/{investigationID}", s.getFindingInvestigation)
	read(investigations+"/{investigationID}/export", s.exportFindingInvestigation)
	const runs = investigations + "/{investigationID}/agent-runs"
	read(runs, s.listInvestigationRuns)
	read(runs+"/{runID}", s.getInvestigationRun)
	read(runs+"/{runID}/export", s.exportInvestigationRun)
	return mux
}

// Legacy readers can set their own cache policy or finish after logout. Check
// the current generation again at first write, including streamed exports.
type historyResponse struct {
	http.ResponseWriter
	server  *Server
	request *http.Request
	started bool
	denied  bool
}

func (w *historyResponse) WriteHeader(status int) {
	if w.started {
		return
	}
	w.started = true
	w.Header().Set("Cache-Control", "private, no-store")
	current := w.request.Context().Value(ownerSessionKey{}).(*ownerSession)
	if w.server.authenticatedOwner(w.request) != current {
		w.denied = true
		for _, key := range []string{"Content-Disposition", "Content-Length", "Content-Range", "Content-Type", "Last-Modified"} {
			w.Header().Del(key)
		}
		coreError(w.ResponseWriter, 401, "session_changed", "unauthenticated", "Refresh the application session")
		return
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *historyResponse) Write(b []byte) (int, error) {
	if !w.started {
		w.WriteHeader(http.StatusOK)
	}
	if w.denied {
		return 0, http.ErrAbortHandler
	}
	if w.request.Context().Err() != nil {
		panic(http.ErrAbortHandler)
	}
	return w.ResponseWriter.Write(b)
}
