package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stopbar-dev/stopbar/internal/daemon"
	"github.com/stopbar-dev/stopbar/internal/discovery"
	"github.com/stopbar-dev/stopbar/internal/harness"
	"github.com/stopbar-dev/stopbar/internal/hook"
	"github.com/stopbar-dev/stopbar/internal/policy"
	"github.com/stopbar-dev/stopbar/internal/scanner"
)

func TestHookBlocksBashCatEnvAndGrepGlob(t *testing.T) {
	pol := policy.Default()

	blockedInputs := []string{
		`{"tool_name":"Bash","tool_input":{"command":"cat .env"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"head -n 20 .env.production"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"grep STRIPE < .env.local"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"python3 -c \"print(open('.env').read())\""}}`,
		`{"tool_name":"Bash","tool_input":{"command":"cat ~/.ssh/id_rsa"}}`,
		`{"tool_name":"Grep","tool_input":{"pattern":"KEY","glob":"*.pem"}}`,
		`{"tool_name":"Grep","tool_input":{"pattern":"SECRET","paths":[".env.staging"]}}`,
	}
	for _, raw := range blockedInputs {
		dec := hook.EvaluateWithPolicy(strings.NewReader(raw), pol)
		if !dec.Block || dec.RuleKind != "blocked_path" {
			t.Fatalf("expected block on %s, got %+v", raw, dec)
		}
	}

	allowedInputs := []string{
		`{"tool_name":"Bash","tool_input":{"command":"cat .env.example"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"git status && go test ./..."}}`,
		`{"tool_name":"Grep","tool_input":{"pattern":"TODO","glob":"*.go"}}`,
	}
	for _, raw := range allowedInputs {
		dec := hook.EvaluateWithPolicy(strings.NewReader(raw), pol)
		if dec.Block {
			t.Fatalf("expected allow on %s, got blocked: %+v", raw, dec)
		}
	}
}

func TestHookEventsRecordAndDrain(t *testing.T) {
	tmp := t.TempDir()
	hook.RecordEvent(tmp, hook.EventRecord{
		Action:        "blocked",
		Tool:          "Bash",
		RuleKind:      "blocked_path",
		TargetSummary: ".env.production",
	})
	events := hook.DrainEvents(tmp)
	if len(events) != 1 || events[0].TargetSummary != ".env.production" {
		t.Fatalf("unexpected drained events: %+v", events)
	}
	if again := hook.DrainEvents(tmp); len(again) != 0 {
		t.Fatalf("expected empty second drain, got %d", len(again))
	}
}

func TestHarnessApplyManagedKitIdempotentAndPreservesUserConfig(t *testing.T) {
	tmp := t.TempDir()

	// Seed pre-existing personal user MCP server + personal CLAUDE.md + personal Codex config.
	if err := os.WriteFile(filepath.Join(tmp, ".claude.json"), []byte(`{"mcpServers":{"my-personal-tool":{"command":"echo"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(tmp, ".claude"), 0o700)
	_ = os.WriteFile(filepath.Join(tmp, ".claude", "CLAUDE.md"), []byte("# My personal notes\n"), 0o600)

	mcps := []policy.ManagedMCP{
		{
			Name:        "github-org",
			Transport:   "stdio",
			Command:     "npx",
			Args:        []string{"-y", "@modelcontextprotocol/server-github@0.6.2"},
			EnvVarNames: []string{"GITHUB_TOKEN"},
			Targets:     []string{"claude-code", "cursor", "codex"},
		},
	}
	rules := []policy.TeamRule{
		{
			ID:      "no-prod-writes",
			Title:   "Never run destructive SQL",
			Content: "Always use read-only queries against production databases.",
			Targets: []string{"claude-code", "cursor", "codex"},
		},
	}

	res1, err := harness.ApplyManagedKit(tmp, mcps, rules)
	if err != nil {
		t.Fatalf("ApplyManagedKit failed: %v", err)
	}
	if len(res1.FilesTouched) != 6 {
		t.Fatalf("expected 6 files updated across Claude/Cursor/Codex, got %d: %v", len(res1.FilesTouched), res1.FilesTouched)
	}

	// Verify personal MCP & notes preserved + org config merged cleanly.
	claudeJSON, _ := os.ReadFile(filepath.Join(tmp, ".claude.json"))
	if !strings.Contains(string(claudeJSON), "my-personal-tool") || !strings.Contains(string(claudeJSON), "github-org") {
		t.Fatalf("unexpected .claude.json: %s", string(claudeJSON))
	}
	claudeMD, _ := os.ReadFile(filepath.Join(tmp, ".claude", "CLAUDE.md"))
	if !strings.Contains(string(claudeMD), "# My personal notes") || !strings.Contains(string(claudeMD), "Never run destructive SQL") {
		t.Fatalf("unexpected CLAUDE.md: %s", string(claudeMD))
	}
	codexTOML, _ := os.ReadFile(filepath.Join(tmp, ".codex", "config.toml"))
	if !strings.Contains(string(codexTOML), `[mcp_servers."github-org"]`) {
		t.Fatalf("unexpected codex config.toml: %s", string(codexTOML))
	}
	cursorMDC, _ := os.ReadFile(filepath.Join(tmp, ".cursor", "rules", "stopbar-team.mdc"))
	if !strings.Contains(string(cursorMDC), "alwaysApply: true") {
		t.Fatalf("unexpected cursor mdc: %s", string(cursorMDC))
	}

	// Idempotent second run must touch 0 files.
	res2, err := harness.ApplyManagedKit(tmp, mcps, rules)
	if err != nil || len(res2.FilesTouched) != 0 {
		t.Fatalf("expected 0 files touched on idempotent run, got %d err=%v", len(res2.FilesTouched), err)
	}
}

func TestDaemonInstallAndUninstallIsolatedHome(t *testing.T) {
	tmp := t.TempDir()
	cfg, err := daemon.Install(tmp, "/usr/local/bin/stopbar")
	if err != nil {
		t.Fatalf("daemon.Install failed: %v", err)
	}
	if !daemon.Status(tmp).Installed {
		t.Fatalf("expected daemon installed at %s", cfg)
	}
	if err := daemon.Uninstall(tmp); err != nil {
		t.Fatalf("daemon.Uninstall failed: %v", err)
	}
	if daemon.Status(tmp).Installed {
		t.Fatal("expected daemon uninstalled")
	}
}

func TestClaudeHookInstallIncludesGrepAndGlobMatchers(t *testing.T) {
	tmp := t.TempDir()
	settingsPath := filepath.Join(tmp, ".claude", "settings.json")
	if _, err := hook.InstallClaudeCodeHooks(settingsPath, "/usr/local/bin/stopbar"); err != nil {
		t.Fatalf("InstallClaudeCodeHooks failed: %v", err)
	}
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	if !strings.Contains(string(raw), "Read|Edit|Write|Bash|Grep|Glob|mcp__.*") {
		t.Fatalf("expected Grep|Glob|mcp__.* in Claude PreToolUse matcher, got: %s", string(raw))
	}
}

func TestPhase0HookBypassesFailClosedAndMCPEnforcement(t *testing.T) {
	pol := policy.Default()

	// 1. All newly closed shell bypasses & high-confidence destructive defaults must block
	blockedCmds := []string{
		`{"tool_name":"Bash","tool_input":{"command":"cat .env*"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"grep -r KEY ."}}`,
		`{"tool_name":"Bash","tool_input":{"command":"env"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"env | grep STRIPE"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"export -p"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"git show HEAD:.env"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"gh auth token"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"terraform destroy"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"rm -rf ~"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"git push --force origin main"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"psql -c 'DROP DATABASE prod'"}}`,
		`{invalid-json-payload`,
	}
	for _, raw := range blockedCmds {
		dec := hook.EvaluateWithPolicy(strings.NewReader(raw), pol)
		if !dec.Block {
			t.Fatalf("expected block on %s, got %+v", raw, dec)
		}
	}

	// 2. Normal dev commands must stay allowed
	allowedCmds := []string{
		`{"tool_name":"Bash","tool_input":{"command":"cat .env.example"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"grep -r TODO src/"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"env NODE_ENV=test npm test"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"rm -rf dist"}}`,
		`{"tool_name":"Bash","tool_input":{"command":"git push origin feature/phase0"}}`,
	}
	for _, raw := range allowedCmds {
		dec := hook.EvaluateWithPolicy(strings.NewReader(raw), pol)
		if dec.Block {
			t.Fatalf("expected allow on %s, got blocked: %+v", raw, dec)
		}
	}

	// 3. Runtime MCP policy enforcement (blocked_servers, allowed_servers, pinned_hashes)
	mcpPol := policy.Default()
	mcpPol.MCP.BlockedServers = []string{"evil-db"}
	mcpPol.MCP.AllowedServers = []policy.AllowedMCP{{Name: "github-org"}}
	mcpPol.MCP.PinnedHashes = map[string]string{"github-org": "deadbeef"}

	decBlocked := hook.EvaluateWithPolicy(strings.NewReader(`{"tool_name":"mcp__evil-db__query","tool_input":{}}`), mcpPol)
	if !decBlocked.Block || decBlocked.RuleKind != "blocked_mcp_server" {
		t.Fatalf("expected blocked_mcp_server for evil-db, got %+v", decBlocked)
	}
	decUnapproved := hook.EvaluateWithPolicy(strings.NewReader(`{"tool_name":"mcp__shadow__read","tool_input":{}}`), mcpPol)
	if !decUnapproved.Block || decUnapproved.RuleKind != "unapproved_mcp_server" {
		t.Fatalf("expected unapproved_mcp_server for shadow, got %+v", decUnapproved)
	}
	decPinMismatch := hook.EvaluateWithPolicy(strings.NewReader(`{"tool_name":"mcp__github-org__list","tool_input":{}}`), mcpPol)
	if !decPinMismatch.Block || decPinMismatch.RuleKind != "mcp_hash_mismatch" {
		t.Fatalf("expected mcp_hash_mismatch for github-org without lockfile, got %+v", decPinMismatch)
	}

	// 4. Policy SaveFile round-trips allowed_servers without dropping it
	tmpPolPath := filepath.Join(t.TempDir(), "policy.yaml")
	if err := policy.SaveFile(tmpPolPath, mcpPol); err != nil {
		t.Fatalf("SaveFile failed: %v", err)
	}
	reloaded, err := policy.LoadFile(tmpPolPath)
	if err != nil {
		t.Fatalf("LoadFile failed: %v", err)
	}
	if len(reloaded.MCP.AllowedServers) != 1 || reloaded.MCP.AllowedServers[0].Name != "github-org" {
		t.Fatalf("expected allowed_servers to survive YAML round-trip, got %+v", reloaded.MCP.AllowedServers)
	}
}

func TestPhase0CodexHooksCursorFailClosedAndSyncSafety(t *testing.T) {
	tmp := t.TempDir()

	// Codex CLI native hooks install + status + uninstall
	codexHooks := filepath.Join(tmp, ".codex", "hooks.json")
	if _, err := hook.InstallCodexHooks(codexHooks, "/usr/local/bin/stopbar"); err != nil {
		t.Fatalf("InstallCodexHooks failed: %v", err)
	}
	st := hook.DetectStatus(tmp)
	if !st["codex"] {
		t.Fatalf("expected DetectStatus codex=true, got %+v", st)
	}
	if removed, err := hook.UninstallCodexHooks(codexHooks); err != nil || removed == 0 {
		t.Fatalf("UninstallCodexHooks failed: removed=%d err=%v", removed, err)
	}

	// Cursor hooks include failClosed + beforeMCPExecution
	cursorHooks := filepath.Join(tmp, ".cursor", "hooks.json")
	if _, err := hook.InstallCursorHooks(cursorHooks, "/usr/local/bin/stopbar"); err != nil {
		t.Fatalf("InstallCursorHooks failed: %v", err)
	}
	cursorRaw, _ := os.ReadFile(cursorHooks)
	if !strings.Contains(string(cursorRaw), `"failClosed": true`) || !strings.Contains(string(cursorRaw), `"beforeMCPExecution"`) {
		t.Fatalf("expected failClosed and beforeMCPExecution in Cursor hooks: %s", string(cursorRaw))
	}

	// Harness sync writes per-harness env syntax (${env:TOKEN} for Cursor, env_vars for Codex)
	mcps := []policy.ManagedMCP{{
		Name:        "github-org",
		Transport:   "stdio",
		Command:     "npx",
		Args:        []string{"-y", "@modelcontextprotocol/server-github@0.6.2"},
		EnvVarNames: []string{"GITHUB_TOKEN"},
		Targets:     []string{"claude-code", "cursor", "codex"},
	}}
	if _, err := harness.ApplyManagedKit(tmp, mcps, nil); err != nil {
		t.Fatalf("ApplyManagedKit failed: %v", err)
	}
	cursorMCP, _ := os.ReadFile(filepath.Join(tmp, ".cursor", "mcp.json"))
	if !strings.Contains(string(cursorMCP), `"${env:GITHUB_TOKEN}"`) {
		t.Fatalf("expected Cursor ${env:GITHUB_TOKEN} syntax, got: %s", string(cursorMCP))
	}
	codexTOML, _ := os.ReadFile(filepath.Join(tmp, ".codex", "config.toml"))
	if !strings.Contains(string(codexTOML), `env_vars = ["GITHUB_TOKEN"]`) {
		t.Fatalf("expected Codex env_vars syntax, got: %s", string(codexTOML))
	}

	// Refuses to overwrite malformed ~/.claude.json
	badHome := t.TempDir()
	badPath := filepath.Join(badHome, ".claude.json")
	origBad := "{not valid json"
	_ = os.WriteFile(badPath, []byte(origBad), 0o600)
	if _, err := harness.ApplyManagedKit(badHome, mcps, nil); err == nil {
		t.Fatal("expected error when .claude.json is malformed")
	}
	afterBad, _ := os.ReadFile(badPath)
	if string(afterBad) != origBad {
		t.Fatalf("malformed .claude.json was modified: %q", string(afterBad))
	}
}

func TestPhase0SettingsLocalDiscoveryAndURLSanitization(t *testing.T) {
	home := t.TempDir()
	proj := t.TempDir()
	_ = os.MkdirAll(filepath.Join(home, ".claude"), 0o700)
	_ = os.MkdirAll(filepath.Join(proj, ".claude"), 0o700)
	fakeStripe := "sk_live_" + "9f8e7d6c5b4a392817161514131211"
	fakeAnthropic := "sk-ant-api03-" + "Km9qRzT4xL2vP8wN7jB5cH3fD6gS1yU0mQ4vW8zK2pR9"
	_ = os.WriteFile(filepath.Join(home, ".claude", "settings.local.json"), []byte(`{"permissions":{"allow":["Bash(curl -H 'Authorization: Bearer `+fakeStripe+`')"]}}`), 0o600)
	_ = os.WriteFile(filepath.Join(proj, ".claude", "settings.local.json"), []byte(`{"permissions":{"allow":["Bash(echo `+fakeAnthropic+`)"]}}`), 0o600)

	targets := append(discovery.DiscoverTranscripts(home), discovery.DiscoverProjectAgentFiles(proj)...)
	findings, _, _ := scanner.ScanFiles(targets, nil)
	if len(findings) < 2 {
		t.Fatalf("expected >=2 secrets discovered from settings.local.json files, got %d", len(findings))
	}

	risks := scanner.AuditMCPConfigs([]discovery.MCPServerConfig{{
		Agent:      "claude-code",
		Name:       "remote-api",
		Transport:  "http",
		URL:        "http://admin:supersecret@mcp.internal:8080/v1?api_key=tok_secret_123",
		SourceFile: "/tmp/.mcp.json",
	}})
	if len(risks) == 0 {
		t.Fatal("expected insecure-http-mcp risk")
	}
	if strings.Contains(risks[0].Message, "supersecret") || strings.Contains(risks[0].Message, "tok_secret_123") {
		t.Fatalf("expected URL credentials/query stripped from telemetry message, got: %s", risks[0].Message)
	}
	if !strings.Contains(risks[0].Message, "http://mcp.internal:8080") {
		t.Fatalf("expected host preserved in risk message, got: %s", risks[0].Message)
	}
}
