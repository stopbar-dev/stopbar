package hook

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/stopbar-dev/stopbar/internal/discovery"
	"github.com/stopbar-dev/stopbar/internal/mcp"
	"github.com/stopbar-dev/stopbar/internal/policy"
	"github.com/stopbar-dev/stopbar/internal/secrets"
)

// AgentHookInput supports Claude Code (PreToolUse / PostToolUse / UserPromptSubmit), Codex CLI
// (PreToolUse / PostToolUse / UserPromptSubmit), and Cursor (beforeReadFile / beforeShellExecution /
// beforeMCPExecution / beforeSubmitPrompt) JSON hook payloads.
type AgentHookInput struct {
	HookEventName string          `json:"hook_event_name"`
	ToolName      string          `json:"tool_name"`
	ToolInput     json.RawMessage `json:"tool_input"`
	ToolResponse  json.RawMessage `json:"tool_response"`
	ToolOutput    json.RawMessage `json:"tool_output"`
	Prompt        string          `json:"prompt"`
	// Cursor / Codex hook fields
	FilePath      string `json:"file_path"`
	Command       string `json:"command"`
	ServerName    string `json:"server_name"`
	MCPServerName string `json:"mcp_server_name"`
	MCPServer     string `json:"mcp_server"`
	Server        string `json:"server"`
}

type Decision struct {
	Block            bool
	Audit            bool
	PostToolWithhold bool   // When true, emit StdoutJSON and exit 0 so Claude Code / Codex honors updatedToolOutput
	Reason           string
	Tool             string
	RuleKind         string
	TargetSummary    string
	StdoutJSON       string // Structured hook output JSON (PostToolUse withholding or Cursor allow)
}

// Evaluate inspects a coding-agent hook event using the default policy.
func Evaluate(r io.Reader) Decision {
	return EvaluateWithPolicy(r, policy.Default())
}

// EvaluateWithPolicy inspects a coding-agent hook event against an explicit Policy.
func EvaluateWithPolicy(r io.Reader, pol policy.Policy) Decision {
	raw, err := io.ReadAll(io.LimitReader(r, 2<<20))
	if err != nil {
		if pol.HookMode != "audit" {
			return Decision{
				Block:         true,
				Reason:        "stopbar blocked hook execution: failed to read hook payload (fail-closed)",
				Tool:          "Hook",
				RuleKind:      "malformed_input",
				TargetSummary: "read_error",
			}
		}
		return Decision{}
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return Decision{}
	}

	custom := compileCustom(pol.CustomDetectors)
	enforce := pol.HookMode != "audit"

	makeDecision := func(tool, ruleKind, target, reason string) Decision {
		if tool == "" {
			tool = "Agent"
		}
		if enforce {
			return Decision{Block: true, Reason: reason, Tool: tool, RuleKind: ruleKind, TargetSummary: target}
		}
		return Decision{Block: false, Audit: true, Reason: "[audit] " + reason, Tool: tool, RuleKind: ruleKind, TargetSummary: target}
	}

	var in AgentHookInput
	if err := json.Unmarshal(raw, &in); err != nil {
		if target, reason, hit := checkSecrets(raw, "hook input", custom); hit {
			return makeDecision("Input", "secret_in_tool", target, reason)
		}
		// Fail closed on malformed JSON in enforce mode so broken/corrupted payloads never bypass policy.
		return makeDecision(
			"Hook",
			"malformed_input",
			"invalid_json",
			"stopbar blocked malformed hook payload (fail-closed policy)",
		)
	}

	toolName := strings.TrimSpace(in.ToolName)
	if toolName == "" && strings.TrimSpace(in.Prompt) != "" {
		toolName = "UserPrompt"
	}

	isCursorEvent := isCursorHookEvent(in)
	allowDecision := func() Decision {
		if isCursorEvent {
			return Decision{StdoutJSON: `{"permission":"allow"}`}
		}
		return Decision{}
	}

	// 0. PostToolUse secret-output withholding (Claude Code / Codex)
	if strings.EqualFold(strings.TrimSpace(in.HookEventName), "PostToolUse") || len(in.ToolResponse) > 0 || len(in.ToolOutput) > 0 {
		outputBytes := in.ToolResponse
		if len(outputBytes) == 0 {
			outputBytes = in.ToolOutput
		}
		if len(outputBytes) > 0 {
			if target, reason, hit := checkSecrets(outputBytes, "tool output", custom); hit {
				tool := nonEmptyStr(toolName, "Tool")
				withheldNotice := fmt.Sprintf("[Stopbar withheld %s output containing a credential (%s). Re-run safely with `stopbar run --env .env -- <command>` so secrets stay masked.]", tool, target)
				d := makeDecision(tool, "secret_in_output", target, reason)
				if enforce {
					d.PostToolWithhold = true
					var updatedOut any = withheldNotice
					if strings.EqualFold(tool, "Bash") {
						updatedOut = map[string]any{
							"stdout":      withheldNotice,
							"stderr":      "",
							"interrupted": false,
							"isImage":     false,
						}
					}
					payload := map[string]any{
						"decision": "block",
						"reason":   withheldNotice,
						"hookSpecificOutput": map[string]any{
							"hookEventName":     "PostToolUse",
							"updatedToolOutput": updatedOut,
						},
					}
					if encoded, mErr := json.Marshal(payload); mErr == nil {
						d.StdoutJSON = string(encoded)
					}
				}
				return d
			}
		}
		if strings.EqualFold(strings.TrimSpace(in.HookEventName), "PostToolUse") {
			return allowDecision()
		}
	}

	// 1. Runtime MCP server enforcement (blocked_servers, allowed_servers, pinned_hashes)
	if serverName := extractMCPServerName(in); serverName != "" {
		if d, hit := evaluateMCPServerPolicy(serverName, nonEmptyStr(toolName, "MCP"), pol, makeDecision); hit {
			return d
		}
	}

	// 1. Prompt submission (Claude / Codex UserPromptSubmit, Cursor beforeSubmitPrompt)
	if strings.TrimSpace(in.Prompt) != "" {
		if target, reason, hit := checkSecrets([]byte(in.Prompt), "prompt", custom); hit {
			return makeDecision("UserPrompt", "secret_in_prompt", target, reason)
		}
	}

	// 2. Top-level file_path / command fields (Cursor / Codex)
	if in.FilePath != "" && pol.MatchesBlockedPathOrSymlink(in.FilePath) {
		return makeDecision(
			nonEmptyStr(toolName, "ReadFile"),
			"blocked_path",
			filepath.Base(in.FilePath),
			fmt.Sprintf("stopbar blocked access to sensitive file %q (policy rule). To run commands using these values safely without exposing them to chat: stopbar run --env %s -- <command>", in.FilePath, filepath.Base(in.FilePath)),
		)
	}
	if in.Command != "" {
		if d, hit := evaluateShellCommand(in.Command, nonEmptyStr(toolName, "Shell"), pol, custom, makeDecision); hit {
			return d
		}
	}

	// 3. Claude Code / Codex PreToolUse tool_input (Read, Edit, Write, Grep, Glob, Bash, MCP, etc.)
	if len(in.ToolInput) > 0 {
		var args map[string]any
		if json.Unmarshal(in.ToolInput, &args) == nil {
			for _, key := range []string{"file_path", "path", "Path", "target_file", "file", "filename", "glob", "pattern_path"} {
				if p, ok := args[key].(string); ok && pol.MatchesBlockedPathOrSymlink(p) {
					return makeDecision(
						nonEmptyStr(toolName, "Tool"),
						"blocked_path",
						filepath.Base(p),
						fmt.Sprintf("stopbar blocked %s access to sensitive credential file %q (preventing plaintext transcript leak). To run commands using these values without exposing them to chat: stopbar run --env %s -- <command>", nonEmptyStr(toolName, "tool"), p, filepath.Base(p)),
					)
				}
			}
			// Handle array paths fields (e.g. `paths: [".env"]`)
			if arr, ok := args["paths"].([]any); ok {
				for _, item := range arr {
					if p, ok := item.(string); ok && pol.MatchesBlockedPathOrSymlink(p) {
						return makeDecision(
							nonEmptyStr(toolName, "Tool"),
							"blocked_path",
							filepath.Base(p),
							fmt.Sprintf("stopbar blocked %s access to sensitive credential file %q", nonEmptyStr(toolName, "tool"), p),
						)
					}
				}
			}
			if cmd, ok := args["command"].(string); ok {
				if d, hit := evaluateShellCommand(cmd, nonEmptyStr(toolName, "Bash"), pol, custom, makeDecision); hit {
					return d
				}
			}
			if cmd, ok := args["cmd"].(string); ok {
				if d, hit := evaluateShellCommand(cmd, nonEmptyStr(toolName, "Bash"), pol, custom, makeDecision); hit {
					return d
				}
			}
		}
		if target, reason, hit := checkSecrets(in.ToolInput, "tool input", custom); hit {
			return makeDecision(nonEmptyStr(toolName, "Tool"), "secret_in_tool", target, reason)
		}
	}

	return allowDecision()
}

func isCursorHookEvent(in AgentHookInput) bool {
	switch strings.TrimSpace(in.HookEventName) {
	case "beforeReadFile", "beforeShellExecution", "beforeMCPExecution", "beforeSubmitPrompt":
		return true
	}
	if strings.TrimSpace(in.ToolName) == "" && (in.FilePath != "" || in.Command != "" || in.MCPServerName != "") {
		return true
	}
	return false
}

func extractMCPServerName(in AgentHookInput) string {
	for _, candidate := range []string{in.MCPServerName, in.ServerName, in.MCPServer, in.Server} {
		if s := strings.TrimSpace(candidate); s != "" {
			return s
		}
	}
	name := strings.TrimSpace(in.ToolName)
	if strings.HasPrefix(name, "mcp__") {
		rest := strings.TrimPrefix(name, "mcp__")
		if idx := strings.Index(rest, "__"); idx > 0 {
			return rest[:idx]
		}
		return rest
	}
	if strings.HasPrefix(name, "mcp:") {
		parts := strings.Split(name, ":")
		if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
			return strings.TrimSpace(parts[1])
		}
	}
	return ""
}

func evaluateMCPServerPolicy(
	serverName, tool string,
	pol policy.Policy,
	makeDecision func(tool, ruleKind, target, reason string) Decision,
) (Decision, bool) {
	lowerSrv := strings.ToLower(strings.TrimSpace(serverName))

	// 1. Explicit blocklist always wins
	for _, blocked := range pol.MCP.BlockedServers {
		if strings.ToLower(strings.TrimSpace(blocked)) == lowerSrv {
			return makeDecision(
				tool,
				"blocked_mcp_server",
				serverName,
				fmt.Sprintf("stopbar blocked MCP server %q (explicitly blocked by org policy)", serverName),
			), true
		}
	}

	// 2. Allowlist enforcement when configured
	if len(pol.MCP.AllowedServers) > 0 {
		allowed := false
		for _, a := range pol.MCP.AllowedServers {
			if strings.ToLower(strings.TrimSpace(a.Name)) == lowerSrv {
				allowed = true
				break
			}
		}
		if !allowed {
			return makeDecision(
				tool,
				"unapproved_mcp_server",
				serverName,
				fmt.Sprintf("stopbar blocked unapproved MCP server %q (not in org allowed_servers list)", serverName),
			), true
		}
	}

	// 3. Pinned hash verification when configured for this server
	if len(pol.MCP.PinnedHashes) > 0 {
		for pinnedName, wantHash := range pol.MCP.PinnedHashes {
			wantHash = strings.TrimSpace(wantHash)
			if strings.ToLower(strings.TrimSpace(pinnedName)) != lowerSrv || wantHash == "" {
				continue
			}
			if strings.HasPrefix(strings.ToLower(wantHash), "cfg:") {
				if !matchesLocalMCPConfigHash(lowerSrv, wantHash) {
					return makeDecision(
						tool,
						"mcp_hash_mismatch",
						serverName,
						fmt.Sprintf("stopbar blocked MCP server %q (local MCP config digest changed from pinned org hash)", serverName),
					), true
				}
				continue
			}
			actualHash := lookupLockedMCPHash(lowerSrv)
			if actualHash == "" || !strings.EqualFold(actualHash, wantHash) {
				return makeDecision(
					tool,
					"mcp_hash_mismatch",
					serverName,
					fmt.Sprintf("stopbar blocked MCP server %q (schema hash mismatch or missing mcp.lock.json pin)", serverName),
				), true
			}
		}
	}

	return Decision{}, false
}

func matchesLocalMCPConfigHash(lowerServerName, wantHash string) bool {
	home, _ := os.UserHomeDir()
	cwd, _ := os.Getwd()
	servers := discovery.DiscoverMCPConfigs(home, cwd)
	for _, s := range servers {
		if s.Disabled {
			continue
		}
		if strings.ToLower(strings.TrimSpace(s.Name)) == lowerServerName {
			if strings.EqualFold(mcp.DeterministicConfigHash(s), wantHash) {
				return true
			}
		}
	}
	return false
}

func lookupLockedMCPHash(lowerServerName string) string {
	var candidates []string
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "mcp.lock.json"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, filepath.Join(home, ".config", "stopbar", "mcp.lock.json"))
	}
	for _, p := range candidates {
		lf, err := mcp.LoadLockfile(p)
		if err != nil || lf == nil {
			continue
		}
		for _, srv := range lf.Servers {
			if strings.ToLower(strings.TrimSpace(srv.Name)) == lowerServerName && srv.ServerHash != "" {
				return srv.ServerHash
			}
		}
	}
	return ""
}

func evaluateShellCommand(
	cmd, tool string,
	pol policy.Policy,
	custom []secrets.CustomRule,
	makeDecision func(tool, ruleKind, target, reason string) Decision,
) (Decision, bool) {
	if pat, matched := pol.MatchesBlockedCommand(cmd); matched {
		return makeDecision(tool, "blocked_command", pat, fmt.Sprintf("stopbar blocked shell command matching org policy %q", pat)), true
	}
	if base, matched := pol.MatchesBlockedPathInCommand(cmd); matched {
		return makeDecision(tool, "blocked_path", base, fmt.Sprintf("stopbar blocked shell command accessing sensitive file %q (preventing plaintext transcript leak). To run tests/commands safely with these env vars masked: stopbar run --env %s -- <command>", base, base)), true
	}
	if target, reason, hit := checkSecrets([]byte(cmd), "shell command", custom); hit {
		return makeDecision(tool, "secret_in_command", target, reason), true
	}
	return Decision{}, false
}

func compileCustom(defs []policy.CustomDetector) []secrets.CustomRule {
	if len(defs) == 0 {
		return nil
	}
	out := make([]secrets.CustomRule, 0, len(defs))
	for _, d := range defs {
		if cr, err := secrets.CompileCustomRule(d.ID, d.Name, d.Severity, d.Pattern); err == nil {
			out = append(out, cr)
		}
	}
	return out
}

func checkSecrets(data []byte, source string, custom []secrets.CustomRule) (string, string, bool) {
	matches := secrets.ScanBytesWithCustom(data, custom)
	for _, m := range matches {
		if m.Severity == secrets.SeverityCritical || m.Severity == secrets.SeverityHigh {
			target := fmt.Sprintf("%s (%s)", m.RuleID, m.Masked)
			reason := fmt.Sprintf("stopbar blocked %s: detected %s (%s). Use an env var reference instead of pasting raw credentials into agent context.", source, m.RuleName, m.Masked)
			return target, reason, true
		}
	}
	return "", "", false
}

func nonEmptyStr(s, fallback string) string {
	if strings.TrimSpace(s) != "" {
		return s
	}
	return fallback
}
