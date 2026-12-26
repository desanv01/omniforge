// Command omniforge runs the OmniForge backend and PostgreSQL stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/desanv01/omniforge/agent"
	"github.com/desanv01/omniforge/config"
	"github.com/desanv01/omniforge/selfupdate"
	"github.com/desanv01/omniforge/server"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

const banner = `
  OmniForge
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI Autonomous Penetration Testing System")
	fmt.Printf("  Version %s · %s/%s · %s · Ready to listen %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main only maps run's result onto the process exit code. The exit code is part
// of the update protocol — the supervising start script reads it to decide
// whether to relaunch us (see selfupdate.ExitRestart) — so the body has to live
// in a function that can *return* rather than os.Exit past its own defers.
func main() {
	if len(os.Args) == 2 && os.Args[1] == "-workbench-recovery-proof" {
		os.Exit(runWorkbenchRecoveryProof())
	}
	os.Exit(run())
}

// An earlier launcher must never satisfy a newer edition's readiness check.
func launchMarker(reviewFlag, workbenchFlag bool) (string, bool) {
	_, review := os.LookupEnv("OMNIFORGE_REVIEW")
	_, workbench := os.LookupEnv("OMNIFORGE_WORKBENCH")
	switch {
	case reviewFlag != review || workbenchFlag != workbench || review && workbench:
		return "", false
	case workbench:
		return "OMNIFORGE-WORKBENCH-READY", true
	case review:
		return "OMNIFORGE-REVIEW-READY", true
	default:
		return "OMNIFORGE-READY", true
	}
}

func run() int {
	var (
		workbenchEdition = flag.Bool("workbench-edition", false, "require a paired Workbench profile")
		reviewEdition    = flag.Bool("review-edition", false, "require a paired Review profile")
		addr             = flag.String("addr", ":8787", "HTTP listen address")
		dataDir          = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy            = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
	)
	flag.Parse()

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	managed := os.Getenv("OMNIFORGE_CORE_PAIRING_FILE") != "" && os.Getenv("OMNIFORGE_OWNER_PIPE") == "1"
	_, defense := os.LookupEnv("OMNIFORGE_DEFENSE")
	_, historyOnly := os.LookupEnv("OMNIFORGE_DEFENSE_HISTORY_ONLY")
	marker, matched := launchMarker(*reviewEdition, *workbenchEdition)
	if !matched {
		log.Print("Launcher and edition must match")
		return 1
	}
	defense = defense || historyOnly || *reviewEdition || *workbenchEdition
	if defense && (!managed || !server.ValidDefenseLaunch(*addr, *proxy)) {
		log.Print("Invalid defense launch configuration")
		return 1
	}
	if !managed {
		printBanner(*addr)
	}

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// Self-update bootstrap: swap in a staged binary, or count a post-swap boot
	// attempt and roll back if the new build keeps dying. Must run before we open
	// the stores or bind a port — this may end with "exit and let the start script
	// relaunch me", and there is no point paying for either first.
	if !defense {
		action, upState := selfupdate.Bootstrap()
		server.SetBootUpdateState(upState)
		if action == selfupdate.Restart {
			return selfupdate.ExitRestart
		}
	}

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] Configuration file: %s", cfgPath)
	} else {
		log.Printf("[config] Configuration file: %s (no file · only use environment variable ARTEX_PG_DSN)", cfgPath)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)
	// The personal launcher holds this anonymous pipe for the lifetime of
	// the paired session. On Windows an owner exit must also close the HTTP
	// listener, even when there is no console to send Ctrl+C.
	if managed {
		go func() {
			var stop [1]byte
			_, _ = os.Stdin.Read(stop[:])
			shutdown(agent.AbortShutdown)
		}()
	}

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	// Surviving this long means a freshly swapped-in build actually works, so drop
	// the upgrade marker and stop counting attempts. Until it fires, every boot
	// increments the count and a build that keeps dying gets rolled back.
	if !defense {
		settle := time.AfterFunc(selfupdate.SettleDelay, selfupdate.Settle)
		defer settle.Stop()
	}

	skillDir := config.SkillDir()
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skill directory: %s", skillDir)
	srv := server.New(ctx, mgr, skillDir, *dataDir, config.BaseDir())
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if defense {
		httpSrv.ReadTimeout = 2 * time.Minute
	}

	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Printf("Could not bind application listener: %v", err)
		return 1
	}
	if managed {
		fmt.Printf("%s %s\n", marker, listener.Addr())
	}
	go func() {
		log.Printf("OmniForge %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	// Two ways out: a signal (normal stop → exit 0, the start script stops looping)
	// or a staged update / rollback (→ exit 75, the script relaunches us and the
	// bootstrap above installs the new build).
	code := 0
	select {
	case <-ctx.Done():
	case <-server.RestartRequested():
		code = selfupdate.ExitRestart
		shutdown(agent.AbortShutdown)
	}

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	return code
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}
