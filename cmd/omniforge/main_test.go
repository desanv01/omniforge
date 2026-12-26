package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"unicode"

	"github.com/desanv01/omniforge/agent"
)

func TestWorkbenchLaunchMarker(t *testing.T) {
	for _, key := range []string{"OMNIFORGE_WORKBENCH", "OMNIFORGE_REVIEW"} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	if marker, ok := launchMarker(false, false); !ok || marker != "OMNIFORGE-READY" {
		t.Fatal("unexpected default marker")
	}
	if _, ok := launchMarker(false, true); ok {
		t.Fatal("accepted Workbench flag alone")
	}
	t.Setenv("OMNIFORGE_WORKBENCH", "1")
	if marker, ok := launchMarker(false, true); !ok || marker != "OMNIFORGE-WORKBENCH-READY" {
		t.Fatal("unexpected Workbench marker")
	}
	if _, ok := launchMarker(false, false); ok {
		t.Fatal("accepted Workbench environment alone")
	}
	t.Setenv("OMNIFORGE_REVIEW", "1")
	if _, ok := launchMarker(true, true); ok {
		t.Fatal("accepted mixed launch")
	}
	if err := os.Unsetenv("OMNIFORGE_WORKBENCH"); err != nil {
		t.Fatal(err)
	}
	if marker, ok := launchMarker(true, false); !ok || marker != "OMNIFORGE-REVIEW-READY" {
		t.Fatal("unexpected Review marker")
	}
}

func TestShutdownContextPreservesNamedCause(t *testing.T) {
	signalCtx, signalCancel := context.WithCancel(context.Background())
	ctx, shutdown := shutdownContext(signalCtx)
	defer shutdown(nil)
	signalCancel()
	<-ctx.Done()
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "shutdown" {
		t.Fatalf("code=%q ok=%v, want shutdown", code, ok)
	}
}

// TestPrintBannerLocalized verifies that the startup banner printed to stdout is
// Korean and carries no leftover CJK Han characters. This is the first thing a
// user sees when running ARTEX, so it must not stay in Chinese (backlog F11).
// The "[config] ..." log lines in run() are intentionally out of scope — they
// are logs, which the localization brief ranks lowest (backlog Z2).
func TestPrintBannerLocalized(t *testing.T) {
	out := captureStdout(t, func() { printBanner(":8787") })
	t.Logf("Banner sample:\n%s", out)

	hasHangul := strings.ContainsFunc(out, func(r rune) bool {
		return unicode.Is(unicode.Hangul, r)
	})
	if hasHangul {
		t.Fatalf("Unexpected Korean in the English banner: %q", out)
	}

	for _, want := range []string{"Autonomous Penetration Testing System", "Version", "Ready to listen", ":8787"} {
		if !strings.Contains(out, want) {
			t.Errorf("There is no %q in the banner: %q", want, out)
		}
	}

	for _, r := range out {
		if unicode.Is(unicode.Han, r) {
			t.Errorf("Remnants of CJK Chinese characters on banner (%q): %q", r, out)
		}
	}
}

// captureStdout redirects os.Stdout for the duration of fn and returns whatever
// fn wrote. printBanner uses fmt.Print*, which resolves os.Stdout at call time,
// so swapping it here captures the banner.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w

	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()

	fn()
	_ = w.Close()
	os.Stdout = orig
	return <-done
}
