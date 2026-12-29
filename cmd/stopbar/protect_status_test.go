package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUsageDefaultVsAll(t *testing.T) {
	var defBuf bytes.Buffer
	if code := run([]string{"help"}, nil, &defBuf, &defBuf); code != 0 {
		t.Fatalf("help exit = %d, want 0", code)
	}
	def := defBuf.String()
	for _, want := range []string{"stopbar scan", "stopbar protect", "stopbar status", "stopbar help --all"} {
		if !strings.Contains(def, want) {
			t.Fatalf("default usage missing %q:\n%s", want, def)
		}
	}
	for _, hidden := range []string{"stopbar trust", "stopbar mcp", "stopbar daemon", "stopbar enroll"} {
		if strings.Contains(def, hidden) {
			t.Fatalf("default usage should hide %q:\n%s", hidden, def)
		}
	}

	var allBuf bytes.Buffer
	if code := run([]string{"help", "--all"}, nil, &allBuf, &allBuf); code != 0 {
		t.Fatalf("help --all exit = %d, want 0", code)
	}
	all := allBuf.String()
	for _, want := range []string{"stopbar scan", "stopbar protect", "stopbar status", "stopbar setup", "stopbar scrub", "stopbar mcp", "stopbar doctor", "stopbar trust", "stopbar daemon", "stopbar sync"} {
		if !strings.Contains(all, want) {
			t.Fatalf("help --all missing %q:\n%s", want, all)
		}
	}
}

func TestProtectAndStatusTempHome(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpHome, ".config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tmpHome, ".cache"))

	// Create a ~/.claude dir so apply/doctor detect Claude Code.
	if err := os.MkdirAll(filepath.Join(tmpHome, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"protect", "--no-daemon"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("stopbar protect exit = %d, stderr=%s\nstdout=%s", code, errBuf.String(), out.String())
	}
	if !strings.Contains(out.String(), "Hook verification:") {
		t.Fatalf("expected hook verification summary, got:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"status"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("stopbar status exit = %d, stderr=%s\nstdout=%s", code, errBuf.String(), out.String())
	}
	status := out.String()
	for _, want := range []string{"Stopbar Status", "Transcripts:", "0 unique leak(s)", "Cloud sync:", "Not connected"} {
		if !strings.Contains(status, want) {
			t.Fatalf("status output missing %q:\n%s", want, status)
		}
	}
}

func TestScanNextStepsSimplified(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpHome, ".config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tmpHome, ".cache"))

	// Clean home points to stopbar status.
	var out, errBuf bytes.Buffer
	if code := run([]string{"scan", "--no-cache"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("clean scan exit = %d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "stopbar status") {
		t.Fatalf("expected clean scan to point to stopbar status:\n%s", out.String())
	}

	// Seed a synthetic secret in a Claude Code transcript and confirm next steps use stopbar protect.
	projDir := filepath.Join(tmpHome, ".claude", "projects", "demo")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	synthetic := "sk_live_" + "51TestStopbarSynthetic99998888"
	if err := os.WriteFile(filepath.Join(projDir, "s.jsonl"), []byte(`{"text":"`+synthetic+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"scan", "--no-cache"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("dirty scan exit = %d, stderr=%s", code, errBuf.String())
	}
	got := out.String()
	if !strings.Contains(got, "stopbar protect --scrub") || !strings.Contains(got, "stopbar protect") {
		t.Fatalf("expected dirty scan to recommend stopbar protect:\n%s", got)
	}
	if strings.Contains(got, "stopbar mcp lock") || strings.Contains(got, "stopbar scrub --all") {
		t.Fatalf("dirty scan should not show old plumbing commands:\n%s", got)
	}
}
