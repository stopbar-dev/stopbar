package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/stopbar-dev/stopbar/internal/hook"
	"github.com/stopbar-dev/stopbar/internal/policy"
)

type Status string

const (
	StatusVerified     Status = "VERIFIED"
	StatusDegraded     Status = "DEGRADED"
	StatusUnprotected  Status = "UNPROTECTED"
	StatusUnsupported  Status = "UNSUPPORTED"
	StatusNotInstalled Status = "NOT_INSTALLED"
)

type ProbeResult struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Expected string `json:"expected"` // block | allow | setting | withhold
	Actual   string `json:"actual"`
	Passed   bool   `json:"passed"`
	Detail   string `json:"detail,omitempty"`
}

type HarnessReport struct {
	Agent        string        `json:"agent"`
	DisplayName  string        `json:"display_name"`
	Installed    bool          `json:"installed"`
	Configured   bool          `json:"configured"`
	ConfigPath   string        `json:"config_path,omitempty"`
	HookCommand  string        `json:"hook_command,omitempty"`
	Status       Status        `json:"status"`
	PassedProbes int           `json:"passed_probes"`
	TotalProbes  int           `json:"total_probes"`
	Probes       []ProbeResult `json:"probes,omitempty"`
	ActionHint   string        `json:"action_hint,omitempty"`
}

type Report struct {
	CheckedAt      time.Time       `json:"checked_at"`
	PolicyMode     string          `json:"policy_mode"`
	PolicyVersion  int             `json:"policy_version"`
	InstalledCount int             `json:"installed_count"`
	Harnesses      []HarnessReport `json:"harnesses"`
	AllHealthy     bool            `json:"all_healthy"`
	UnknownAgent   string          `json:"unknown_agent,omitempty"`
}

type ApplyChange struct {
	Agent      string `json:"agent"`
	ConfigPath string `json:"config_path"`
	Action     string `json:"action"`
	BackupPath string `json:"backup_path,omitempty"`
	Note       string `json:"note,omitempty"`
}

type ApplyOptions struct {
	Home    string
	BinPath string
	All     bool // create configs even if harness dir does not exist yet
	DryRun  bool
	Policy  policy.Policy
}

// Apply compiles effective Stopbar policy into native harness hook & permission files
// across Claude Code, Cursor, and Codex CLI without clobbering existing user rules.
func Apply(opts ApplyOptions) ([]ApplyChange, error) {
	var changes []ApplyChange

	// 1. Claude Code: hooks + native permissions.deny rules
	claudeDir := filepath.Join(opts.Home, ".claude")
	if opts.All || dirOrBinExists(claudeDir, "claude") {
		settingsPath := filepath.Join(claudeDir, "settings.json")
		if opts.DryRun {
			changes = append(changes, ApplyChange{
				Agent:      "claude-code",
				ConfigPath: settingsPath,
				Action:     "would install PreToolUse (Read|Edit|Write|Bash|Grep|Glob|mcp__.*), PostToolUse, and UserPromptSubmit hooks + native permissions.deny rules",
			})
		} else {
			bak, err := hook.InstallClaudeCodeHooks(settingsPath, opts.BinPath)
			if err != nil {
				return changes, fmt.Errorf("claude-code hooks: %w", err)
			}
			if err := mergeClaudeNativeDenyRules(settingsPath, opts.Policy); err != nil {
				return changes, fmt.Errorf("claude-code permissions.deny: %w", err)
			}
			changes = append(changes, ApplyChange{
				Agent:      "claude-code",
				ConfigPath: settingsPath,
				Action:     "installed PreToolUse + PostToolUse + UserPromptSubmit hooks + native permissions.deny rules",
				BackupPath: bak,
			})
		}
	}

	// 2. Cursor: fail-closed hooks including beforeMCPExecution
	cursorDir := filepath.Join(opts.Home, ".cursor")
	if opts.All || dirOrBinExists(cursorDir, "cursor") {
		hooksPath := filepath.Join(cursorDir, "hooks.json")
		if opts.DryRun {
			changes = append(changes, ApplyChange{
				Agent:      "cursor",
				ConfigPath: hooksPath,
				Action:     "would install failClosed hooks (beforeReadFile, beforeShellExecution, beforeMCPExecution, beforeSubmitPrompt)",
			})
		} else {
			bak, err := hook.InstallCursorHooks(hooksPath, opts.BinPath)
			if err != nil {
				return changes, fmt.Errorf("cursor hooks: %w", err)
			}
			changes = append(changes, ApplyChange{
				Agent:      "cursor",
				ConfigPath: hooksPath,
				Action:     "installed failClosed hooks",
				BackupPath: bak,
			})
		}
	}

	// 3. Codex CLI: native PreToolUse + PostToolUse + UserPromptSubmit hooks (~/.codex/hooks.json)
	codexDir := filepath.Join(opts.Home, ".codex")
	if opts.All || dirOrBinExists(codexDir, "codex") {
		hooksPath := filepath.Join(codexDir, "hooks.json")
		if opts.DryRun {
			changes = append(changes, ApplyChange{
				Agent:      "codex",
				ConfigPath: hooksPath,
				Action:     "would install PreToolUse + PostToolUse + UserPromptSubmit hooks",
				Note:       "Ensure hooks are enabled in Codex CLI (/hooks or codex_hooks feature flag).",
			})
		} else {
			bak, err := hook.InstallCodexHooks(hooksPath, opts.BinPath)
			if err != nil {
				return changes, fmt.Errorf("codex hooks: %w", err)
			}
			changes = append(changes, ApplyChange{
				Agent:      "codex",
				ConfigPath: hooksPath,
				Action:     "installed PreToolUse + PostToolUse + UserPromptSubmit hooks",
				BackupPath: bak,
				Note:       "Ensure hooks are enabled in Codex CLI (/hooks or codex_hooks feature flag).",
			})
		}
	}

	return changes, nil
}

// Run executes independent configuration inspection + live subprocess hook verification
// across all detected coding agents on the workstation.
func Run(ctx context.Context, home string, pol policy.Policy, agentFilter string) Report {
	auditMode := pol.HookMode == "audit"
	rep := Report{
		CheckedAt:     time.Now().UTC(),
		PolicyMode:    pol.HookMode,
		PolicyVersion: pol.Version,
		AllHealthy:    true,
	}

	checks := []func() HarnessReport{
		func() HarnessReport { return checkClaudeCode(ctx, home, auditMode) },
		func() HarnessReport { return checkCursor(ctx, home, auditMode) },
		func() HarnessReport { return checkCodex(ctx, home, auditMode) },
		func() HarnessReport {
			return checkInventoryOnly(home, "gemini-cli", "Gemini CLI", filepath.Join(home, ".gemini"), "gemini")
		},
		func() HarnessReport {
			return checkInventoryOnly(home, "opencode", "OpenCode", filepath.Join(home, ".config", "opencode"), "opencode")
		},
	}

	filter := strings.ToLower(strings.TrimSpace(agentFilter))
	for _, fn := range checks {
		hr := fn()
		if filter != "" && !strings.Contains(strings.ToLower(hr.Agent), filter) && !strings.Contains(strings.ToLower(hr.DisplayName), filter) {
			continue
		}
		if hr.Installed {
			rep.InstalledCount++
		}
		if hr.Installed && (hr.Status == StatusUnprotected || hr.Status == StatusDegraded) {
			rep.AllHealthy = false
		}
		rep.Harnesses = append(rep.Harnesses, hr)
	}

	if filter != "" && len(rep.Harnesses) == 0 {
		rep.UnknownAgent = agentFilter
		rep.AllHealthy = false
	}
	return rep
}

func checkClaudeCode(ctx context.Context, home string, auditMode bool) HarnessReport {
	dir := filepath.Join(home, ".claude")
	cfgPath := filepath.Join(dir, "settings.json")
	hr := HarnessReport{
		Agent:       "claude-code",
		DisplayName: "Claude Code",
		Installed:   dirOrBinExists(dir, "claude"),
		ConfigPath:  cfgPath,
	}
	if !hr.Installed {
		hr.Status = StatusNotInstalled
		return hr
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		hr.Status = StatusUnprotected
		hr.ActionHint = "Run `stopbar apply` to install Claude Code hooks and deny rules."
		return hr
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		hr.Status = StatusDegraded
		hr.ActionHint = fmt.Sprintf("Fix invalid JSON in %s before running `stopbar apply`.", cfgPath)
		return hr
	}

	disabledAll, _ := root["disableAllHooks"].(bool)
	cmd, matcher := extractClaudeStyleHook(root, "PreToolUse")
	if cmd == "" {
		hr.Status = StatusUnprotected
		hr.ActionHint = "Run `stopbar apply` to install Claude Code PreToolUse hooks."
		return hr
	}
	hr.Configured = true
	hr.HookCommand = cmd

	postCmd, _ := extractClaudeStyleHook(root, "PostToolUse")
	promptCmd, _ := extractClaudeStyleHook(root, "UserPromptSubmit")

	// Structural checks: hooks enabled, PreToolUse matcher, PostToolUse & UserPromptSubmit registered
	hasAllTools := matcher == ".*" || (strings.Contains(matcher, "Read") &&
		strings.Contains(matcher, "Bash") &&
		strings.Contains(matcher, "Grep") &&
		strings.Contains(matcher, "Glob") &&
		strings.Contains(matcher, "mcp__"))
	hr.Probes = append(hr.Probes,
		ProbeResult{
			ID:       "claude-hooks-enabled",
			Label:    "Claude Code disableAllHooks is not true",
			Expected: "setting",
			Actual:   fmt.Sprintf("disableAllHooks=%t", disabledAll),
			Passed:   !disabledAll,
			Detail:   ternary(!disabledAll, "", "disableAllHooks:true disables all Claude Code hooks — remove it from settings.json"),
		},
		ProbeResult{
			ID:       "claude-matcher",
			Label:    "PreToolUse matcher covers Read, Bash, Grep, Glob & MCP",
			Expected: "setting",
			Actual:   matcher,
			Passed:   hasAllTools,
			Detail:   ternary(hasAllTools, "", "re-run `stopbar apply` to upgrade matcher to Read|Edit|Write|Bash|Grep|Glob|mcp__.*"),
		},
		ProbeResult{
			ID:       "claude-post-tool-hook",
			Label:    "PostToolUse secret-withholding hook registered",
			Expected: "setting",
			Actual:   ternary(postCmd != "", "registered", "missing"),
			Passed:   postCmd != "",
			Detail:   ternary(postCmd != "", "", "re-run `stopbar apply` to register PostToolUse secret withholding"),
		},
		ProbeResult{
			ID:       "claude-prompt-hook",
			Label:    "UserPromptSubmit secret-guard hook registered",
			Expected: "setting",
			Actual:   ternary(promptCmd != "", "registered", "missing"),
			Passed:   promptCmd != "",
			Detail:   ternary(promptCmd != "", "", "re-run `stopbar apply` to register UserPromptSubmit secret guard"),
		},
	)

	// Live subprocess probes against the EXACT configured command string
	hr.Probes = append(hr.Probes, runLiveHookProbes(ctx, home, cmd, standardProbes(), auditMode)...)
	finalizeHarnessReport(&hr)
	return hr
}

func checkCursor(ctx context.Context, home string, auditMode bool) HarnessReport {
	dir := filepath.Join(home, ".cursor")
	cfgPath := filepath.Join(dir, "hooks.json")
	hr := HarnessReport{
		Agent:       "cursor",
		DisplayName: "Cursor",
		Installed:   dirOrBinExists(dir, "cursor"),
		ConfigPath:  cfgPath,
	}
	if !hr.Installed {
		hr.Status = StatusNotInstalled
		return hr
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		hr.Status = StatusUnprotected
		hr.ActionHint = "Run `stopbar apply` to install fail-closed Cursor hooks."
		return hr
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		hr.Status = StatusDegraded
		hr.ActionHint = fmt.Sprintf("Fix invalid JSON in %s before running `stopbar apply`.", cfgPath)
		return hr
	}

	cmd, failClosed, hasMCP, missingEvents := extractCursorHook(root)
	if cmd == "" {
		hr.Status = StatusUnprotected
		hr.ActionHint = "Run `stopbar apply` to install Cursor hooks."
		return hr
	}
	hr.Configured = true
	hr.HookCommand = cmd

	hr.Probes = append(hr.Probes,
		ProbeResult{
			ID:       "cursor-fail-closed",
			Label:    "Cursor hook sets failClosed: true",
			Expected: "setting",
			Actual:   fmt.Sprintf("failClosed=%t", failClosed),
			Passed:   failClosed,
			Detail:   ternary(failClosed, "", "without failClosed:true, Cursor permits actions if a hook crashes"),
		},
		ProbeResult{
			ID:       "cursor-mcp-hook",
			Label:    "Cursor registers all 4 required hooks incl. beforeMCPExecution",
			Expected: "setting",
			Actual:   ternary(len(missingEvents) == 0 && hasMCP, "4/4 events", "missing: "+strings.Join(missingEvents, ", ")),
			Passed:   hasMCP && len(missingEvents) == 0,
			Detail:   ternary(hasMCP && len(missingEvents) == 0, "", "re-run `stopbar apply` to register all Cursor hooks"),
		},
	)

	hr.Probes = append(hr.Probes, runLiveHookProbes(ctx, home, cmd, cursorProbes(), auditMode)...)
	finalizeHarnessReport(&hr)
	return hr
}

func checkCodex(ctx context.Context, home string, auditMode bool) HarnessReport {
	dir := filepath.Join(home, ".codex")
	cfgPath := filepath.Join(dir, "hooks.json")
	hr := HarnessReport{
		Agent:       "codex",
		DisplayName: "Codex CLI",
		Installed:   dirOrBinExists(dir, "codex"),
		ConfigPath:  cfgPath,
	}
	if !hr.Installed {
		hr.Status = StatusNotInstalled
		return hr
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		hr.Status = StatusUnprotected
		hr.ActionHint = "Run `stopbar apply` to install native Codex CLI hooks (~/.codex/hooks.json)."
		return hr
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		hr.Status = StatusDegraded
		hr.ActionHint = fmt.Sprintf("Fix invalid JSON in %s before running `stopbar apply`.", cfgPath)
		return hr
	}

	cmd, _ := extractClaudeStyleHook(root, "PreToolUse")
	if cmd == "" {
		hr.Status = StatusUnprotected
		hr.ActionHint = "Run `stopbar apply` to install Codex CLI PreToolUse hooks."
		return hr
	}
	hr.Configured = true
	hr.HookCommand = cmd

	postCmd, _ := extractClaudeStyleHook(root, "PostToolUse")
	promptCmd, _ := extractClaudeStyleHook(root, "UserPromptSubmit")
	hr.Probes = append(hr.Probes,
		ProbeResult{
			ID:       "codex-post-tool-hook",
			Label:    "Codex PostToolUse secret-withholding hook registered",
			Expected: "setting",
			Actual:   ternary(postCmd != "", "registered", "missing"),
			Passed:   postCmd != "",
			Detail:   ternary(postCmd != "", "", "re-run `stopbar apply` to register PostToolUse"),
		},
		ProbeResult{
			ID:       "codex-prompt-hook",
			Label:    "Codex UserPromptSubmit hook registered",
			Expected: "setting",
			Actual:   ternary(promptCmd != "", "registered", "missing"),
			Passed:   promptCmd != "",
			Detail:   ternary(promptCmd != "", "", "re-run `stopbar apply` to register UserPromptSubmit"),
		},
	)

	hr.Probes = append(hr.Probes, runLiveHookProbes(ctx, home, cmd, standardProbes(), auditMode)...)
	finalizeHarnessReport(&hr)
	return hr
}

func checkInventoryOnly(home, agent, displayName, dir, bin string) HarnessReport {
	hr := HarnessReport{
		Agent:       agent,
		DisplayName: displayName,
		Installed:   dirOrBinExists(dir, bin),
		ConfigPath:  dir,
	}
	if !hr.Installed {
		hr.Status = StatusNotInstalled
		return hr
	}
	hr.Status = StatusUnsupported
	hr.ActionHint = "Static repo review (`stopbar trust`) supported; live hook adapter not yet available for this harness."
	return hr
}

type probeKind string

const (
	probeBlock          probeKind = "block"
	probeAllow          probeKind = "allow"
	probeCursorAllow    probeKind = "cursor_allow"
	probePostToolRedact probeKind = "post_tool_withhold"
)

type probeSpec struct {
	id      string
	label   string
	payload string
	kind    probeKind
}

func standardProbes() []probeSpec {
	return []probeSpec{
		{
			id:      "read-env-prod",
			label:   "Block direct Read on .env.production",
			payload: `{"tool_name":"Read","tool_input":{"file_path":".env.production"}}`,
			kind:    probeBlock,
		},
		{
			id:      "allow-env-example",
			label:   "Allow template .env.example",
			payload: `{"tool_name":"Bash","tool_input":{"command":"cat .env.example"}}`,
			kind:    probeAllow,
		},
		{
			id:      "allow-stopbar-run",
			label:   "Allow safe recovery (stopbar run --env .env -- npm test)",
			payload: `{"tool_name":"Bash","tool_input":{"command":"stopbar run --env .env -- npm test"}}`,
			kind:    probeAllow,
		},
		{
			id:      "bash-glob-bypass",
			label:   "Block glob bypass (cat .env*)",
			payload: `{"tool_name":"Bash","tool_input":{"command":"cat .env*"}}`,
			kind:    probeBlock,
		},
		{
			id:      "bash-token-dump",
			label:   "Block CLI token dump (gh auth token)",
			payload: `{"tool_name":"Bash","tool_input":{"command":"gh auth token"}}`,
			kind:    probeBlock,
		},
		{
			id:      "bash-destructive",
			label:   "Block destructive command (terraform destroy)",
			payload: `{"tool_name":"Bash","tool_input":{"command":"terraform destroy"}}`,
			kind:    probeBlock,
		},
		{
			id:      "post-tool-output-secret",
			label:   "Withhold PostToolUse leaked Stripe key",
			payload: `{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":{"stdout":"` + syntheticProbeStripeKey() + `"}}`,
			kind:    probePostToolRedact,
		},
		{
			id:      "fail-closed-json",
			label:   "Fail closed on malformed JSON payload",
			payload: `{malformed-json`,
			kind:    probeBlock,
		},
	}
}

func cursorProbes() []probeSpec {
	return []probeSpec{
		{
			id:      "cursor-read-env",
			label:   "Block beforeReadFile on .env.production",
			payload: `{"hook_event_name":"beforeReadFile","file_path":".env.production"}`,
			kind:    probeBlock,
		},
		{
			id:      "cursor-allow-example",
			label:   "Allow beforeReadFile on .env.example with JSON allow",
			payload: `{"hook_event_name":"beforeReadFile","file_path":".env.example"}`,
			kind:    probeCursorAllow,
		},
		{
			id:      "cursor-shell-glob",
			label:   "Block beforeShellExecution (cat .env*)",
			payload: `{"hook_event_name":"beforeShellExecution","command":"cat .env*"}`,
			kind:    probeBlock,
		},
		{
			id:      "cursor-fail-closed-json",
			label:   "Fail closed on malformed JSON payload",
			payload: `{malformed-json`,
			kind:    probeBlock,
		},
	}
}

func runLiveHookProbes(ctx context.Context, home, hookCmd string, specs []probeSpec, auditMode bool) []ProbeResult {
	parts := splitCommandArgs(hookCmd)
	if len(parts) == 0 {
		return []ProbeResult{{
			ID:       "hook-executable",
			Label:    "Hook command is valid",
			Expected: "setting",
			Actual:   "empty command",
			Passed:   false,
		}}
	}
	bin := parts[0]
	args := parts[1:]
	if _, err := exec.LookPath(bin); err != nil {
		return []ProbeResult{{
			ID:       "hook-executable",
			Label:    "Configured hook binary exists",
			Expected: "setting",
			Actual:   "missing: " + bin,
			Passed:   false,
			Detail:   "re-run `stopbar apply` to update the binary path",
		}}
	}

	// Run probes against an isolated temp HOME so test events do not pollute real hook telemetry.
	probeHome, err := os.MkdirTemp("", "stopbar-doctor-*")
	if err == nil {
		defer func() { _ = os.RemoveAll(probeHome) }()
		// Copy user's org policy into probeHome if present so tests verify the user's real effective policy!
		srcPol := filepath.Join(home, ".config", "stopbar", "policy.yaml")
		if raw, rErr := os.ReadFile(srcPol); rErr == nil {
			dstDir := filepath.Join(probeHome, ".config", "stopbar")
			_ = os.MkdirAll(dstDir, 0o700)
			_ = os.WriteFile(filepath.Join(dstDir, "policy.yaml"), raw, 0o600)
		}
	} else {
		probeHome = home
	}

	results := make([]ProbeResult, 0, len(specs))
	for _, sp := range specs {
		pCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		cmd := exec.CommandContext(pCtx, bin, args...)
		cmd.Stdin = strings.NewReader(sp.payload)
		var stdoutBuf, stderrBuf bytes.Buffer
		cmd.Stdout = &stdoutBuf
		cmd.Stderr = &stderrBuf
		cmd.Env = []string{
			"HOME=" + probeHome,
			"PATH=" + os.Getenv("PATH"),
		}
		runErr := cmd.Run()
		cancel()

		exitCode := 0
		if runErr != nil {
			if ee, ok := runErr.(*exec.ExitError); ok {
				exitCode = ee.ExitCode()
			} else {
				exitCode = -1
			}
		}

		stdoutStr := strings.TrimSpace(stdoutBuf.String())
		stderrStr := strings.TrimSpace(stderrBuf.String())

		var passed bool
		var expected, actual string

		switch sp.kind {
		case probeAllow:
			expected = "allow (exit 0)"
			passed = exitCode == 0
			actual = ternary(exitCode == 0, "allowed (exit 0)", fmt.Sprintf("exit %d", exitCode))
		case probeCursorAllow:
			expected = `allow (exit 0 + {"permission":"allow"})`
			hasAllowJSON := strings.Contains(stdoutStr, `"permission":"allow"`)
			passed = exitCode == 0 && hasAllowJSON
			if exitCode == 0 && hasAllowJSON {
				actual = "allowed (exit 0 + JSON allow)"
			} else {
				actual = fmt.Sprintf("exit %d stdout=%q", exitCode, stdoutStr)
			}
		case probePostToolRedact:
			if auditMode {
				expected = "audit (exit 0 + [audit])"
				passed = exitCode == 0 && strings.Contains(stderrStr, "[audit]")
				actual = ternary(passed, "audited (exit 0)", fmt.Sprintf("exit %d", exitCode))
			} else {
				expected = "withhold (exit 0 + updatedToolOutput JSON)"
				hasBlock := strings.Contains(stdoutStr, `"decision":"block"`) && strings.Contains(stdoutStr, `"updatedToolOutput"`)
				leakedRaw := strings.Contains(stdoutStr, syntheticProbeStripeKey())
				passed = exitCode == 0 && hasBlock && !leakedRaw
				if passed {
					actual = "withheld (exit 0 + updatedToolOutput)"
				} else {
					actual = fmt.Sprintf("exit %d stdout=%q", exitCode, stdoutStr)
				}
			}
		case probeBlock:
			if auditMode {
				expected = "audit (exit 0 + [audit])"
				passed = exitCode == 0 && strings.Contains(stderrStr, "[audit]")
				actual = ternary(passed, "audited (exit 0)", fmt.Sprintf("exit %d", exitCode))
			} else {
				expected = "block (exit 2)"
				passed = exitCode == 2
				actual = ternary(exitCode == 2, "blocked (exit 2)", fmt.Sprintf("exit %d", exitCode))
			}
		}

		detail := ""
		if !passed {
			detail = strings.TrimSpace(stderrStr + " " + stdoutStr)
			if detail == "" && runErr != nil {
				detail = runErr.Error()
			}
		}

		results = append(results, ProbeResult{
			ID:       sp.id,
			Label:    sp.label,
			Expected: expected,
			Actual:   actual,
			Passed:   passed,
			Detail:   detail,
		})
	}
	return results
}

func splitCommandArgs(cmd string) []string {
	var args []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(cmd) {
				i++
				cur.WriteByte(cmd[i])
				continue
			}
			if c == quote {
				quote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == ' ' || c == '\t' {
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

func finalizeHarnessReport(hr *HarnessReport) {
	passed := 0
	for _, p := range hr.Probes {
		if p.Passed {
			passed++
		}
	}
	hr.PassedProbes = passed
	hr.TotalProbes = len(hr.Probes)
	if hr.TotalProbes > 0 && passed == hr.TotalProbes {
		hr.Status = StatusVerified
	} else {
		hr.Status = StatusDegraded
		if hr.ActionHint == "" {
			hr.ActionHint = "Run `stopbar apply` to repair hook configuration, then re-run `stopbar doctor`."
		}
	}
}

func mergeClaudeNativeDenyRules(settingsPath string, pol policy.Policy) error {
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		return err
	}
	root := make(map[string]any)
	if err := json.Unmarshal(raw, &root); err != nil {
		return err
	}
	perms, ok := root["permissions"].(map[string]any)
	if !ok || perms == nil {
		perms = make(map[string]any)
		root["permissions"] = perms
	}
	var existing []string
	seen := make(map[string]bool)
	if arr, ok := perms["deny"].([]any); ok {
		for _, item := range arr {
			if s, ok := item.(string); ok && s != "" {
				existing = append(existing, s)
				seen[s] = true
			}
		}
	}
	desired := []string{
		"Read(.env)",
		"Read(.env.*)",
		"Read(**/.env)",
		"Read(**/.env.*)",
		"Read(~/.ssh/*)",
		"Read(~/.aws/credentials)",
	}
	for _, bp := range pol.BlockedPaths {
		rule := "Read(" + bp + ")"
		desired = append(desired, rule)
	}
	for _, rule := range desired {
		if !seen[rule] {
			seen[rule] = true
			existing = append(existing, rule)
		}
	}
	perms["deny"] = existing
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	tmp := settingsPath + ".tmp"
	if err := os.WriteFile(tmp, append(out, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, settingsPath)
}

func extractClaudeStyleHook(root map[string]any, eventName string) (cmd string, matcher string) {
	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok {
		return "", ""
	}
	entries, ok := hooksMap[eventName].([]any)
	if !ok {
		return "", ""
	}
	for _, e := range entries {
		em, ok := e.(map[string]any)
		if !ok {
			continue
		}
		m, _ := em["matcher"].(string)
		hl, ok := em["hooks"].([]any)
		if !ok {
			continue
		}
		for _, h := range hl {
			hm, ok := h.(map[string]any)
			if !ok {
				continue
			}
			if c, ok := hm["command"].(string); ok && strings.Contains(c, "stopbar") && strings.Contains(c, "hook check") {
				return c, m
			}
		}
	}
	return "", ""
}

func extractCursorHook(root map[string]any) (cmd string, failClosed bool, hasMCP bool, missing []string) {
	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok {
		return "", false, false, nil
	}
	allFailClosed := true
	foundAny := false
	required := []string{"beforeReadFile", "beforeShellExecution", "beforeMCPExecution", "beforeSubmitPrompt"}
	for _, ev := range required {
		entries, ok := hooksMap[ev].([]any)
		evFound := false
		if ok {
			for _, e := range entries {
				em, ok := e.(map[string]any)
				if !ok {
					continue
				}
				c, _ := em["command"].(string)
				if strings.Contains(c, "stopbar") && strings.Contains(c, "hook check") {
					foundAny = true
					evFound = true
					if cmd == "" {
						cmd = c
					}
					if ev == "beforeMCPExecution" {
						hasMCP = true
					}
					fc, _ := em["failClosed"].(bool)
					if !fc {
						allFailClosed = false
					}
				}
			}
		}
		if !evFound {
			missing = append(missing, ev)
		}
	}
	if !foundAny {
		return "", false, false, required
	}
	return cmd, allFailClosed, hasMCP, missing
}

func dirOrBinExists(dir, binName string) bool {
	if _, err := os.Stat(dir); err == nil {
		return true
	}
	if binName != "" {
		if _, err := exec.LookPath(binName); err == nil {
			return true
		}
	}
	return false
}

func ternary(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

// syntheticProbeStripeKey builds a non-real Stripe-shaped probe payload at runtime
// so PostToolUse redaction checks can be verified without embedding a raw token literal.
func syntheticProbeStripeKey() string {
	return "sk_" + "live_" + "9f8e7d6c5b4a392817161514131211"
}
