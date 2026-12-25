package hook

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const hookCmdSuffix = "hook check"

// InstallClaudeCodeHooks safely backs up settingsPath and merges idempotent PreToolUse
// and UserPromptSubmit hook entries calling `<binPath> hook check`.
func InstallClaudeCodeHooks(settingsPath, binPath string) (backupPath string, err error) {
	root := make(map[string]any)
	raw, readErr := os.ReadFile(settingsPath)
	if readErr == nil && len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &root); err != nil {
			return "", fmt.Errorf("parse %s: %w", settingsPath, err)
		}
		backupPath = settingsPath + ".stopbar-bak-" + time.Now().Format("20060102-150405")
		if err := os.WriteFile(backupPath, raw, 0o600); err != nil {
			return "", fmt.Errorf("write backup: %w", err)
		}
	}

	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok || hooksMap == nil {
		hooksMap = make(map[string]any)
		root["hooks"] = hooksMap
	}

	cmdStr := formatHookCommand(binPath)
	upsertClaudeHook(hooksMap, "PreToolUse", "Read|Edit|Write|Bash|Grep|Glob|mcp__.*", cmdStr)
	upsertClaudeHook(hooksMap, "PostToolUse", "Bash|Read|mcp__.*", cmdStr)
	upsertClaudeHook(hooksMap, "UserPromptSubmit", "", cmdStr)

	return backupPath, writeJSONAtomic(settingsPath, root)
}

// UninstallClaudeCodeHooks removes only stopbar hook entries and Stopbar-managed
// permissions.deny entries from settingsPath.
func UninstallClaudeCodeHooks(settingsPath string) (removed int, err error) {
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		return 0, err
	}
	root := make(map[string]any)
	if err := json.Unmarshal(raw, &root); err != nil {
		return 0, err
	}
	if hooksMap, ok := root["hooks"].(map[string]any); ok && hooksMap != nil {
		for _, eventName := range []string{"PreToolUse", "PostToolUse", "UserPromptSubmit"} {
			entries, ok := hooksMap[eventName].([]any)
			if !ok {
				continue
			}
			var kept []any
			for _, e := range entries {
				if isStopbarClaudeEntry(e) {
					removed++
					continue
				}
				kept = append(kept, e)
			}
			if len(kept) == 0 {
				delete(hooksMap, eventName)
			} else {
				hooksMap[eventName] = kept
			}
		}
	}

	// Also clean up Stopbar-managed permissions.deny entries written by `stopbar apply`.
	if perms, ok := root["permissions"].(map[string]any); ok && perms != nil {
		if arr, ok := perms["deny"].([]any); ok {
			managed := defaultManagedClaudeDenyRules()
			var kept []any
			for _, item := range arr {
				if s, ok := item.(string); ok && managed[s] {
					removed++
					continue
				}
				kept = append(kept, item)
			}
			if len(kept) == 0 {
				delete(perms, "deny")
			} else {
				perms["deny"] = kept
			}
		}
	}

	if removed == 0 {
		return 0, nil
	}
	return removed, writeJSONAtomic(settingsPath, root)
}

func defaultManagedClaudeDenyRules() map[string]bool {
	rules := []string{
		"Read(.env)",
		"Read(.env.*)",
		"Read(**/.env)",
		"Read(**/.env.*)",
		"Read(~/.ssh/*)",
		"Read(~/.aws/credentials)",
		"Read(*.pem)",
		"Read(*.key)",
		"Read(id_rsa)",
		"Read(id_ed25519)",
		"Read(credentials)",
		"Read(.netrc)",
		"Read(.npmrc)",
		"Read(.pypirc)",
		"Read(auth.json)",
	}
	out := make(map[string]bool, len(rules))
	for _, r := range rules {
		out[r] = true
	}
	return out
}

func formatHookCommand(binPath string) string {
	binPath = strings.TrimSpace(binPath)
	if strings.ContainsAny(binPath, " \t") && !strings.HasPrefix(binPath, `"`) {
		return `"` + binPath + `" ` + hookCmdSuffix
	}
	return binPath + " " + hookCmdSuffix
}

// InstallCursorHooks installs idempotent fail-closed Cursor hooks into ~/.cursor/hooks.json.
func InstallCursorHooks(hooksPath, binPath string) (backupPath string, err error) {
	root := map[string]any{"version": 1, "hooks": map[string]any{}}
	if raw, err := os.ReadFile(hooksPath); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &root); err != nil {
			return "", fmt.Errorf("parse %s: %w", hooksPath, err)
		}
		backupPath = hooksPath + ".stopbar-bak-" + time.Now().Format("20060102-150405")
		if err := os.WriteFile(backupPath, raw, 0o600); err != nil {
			return "", err
		}
	}
	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok || hooksMap == nil {
		hooksMap = make(map[string]any)
		root["hooks"] = hooksMap
	}
	cmdStr := formatHookCommand(binPath)
	for _, ev := range []string{"beforeReadFile", "beforeShellExecution", "beforeMCPExecution", "beforeSubmitPrompt"} {
		upsertCursorHook(hooksMap, ev, cmdStr)
	}
	return backupPath, writeJSONAtomic(hooksPath, root)
}

// UninstallCursorHooks removes only stopbar hook entries from ~/.cursor/hooks.json.
func UninstallCursorHooks(hooksPath string) (removed int, err error) {
	raw, err := os.ReadFile(hooksPath)
	if err != nil {
		return 0, err
	}
	root := make(map[string]any)
	if err := json.Unmarshal(raw, &root); err != nil {
		return 0, err
	}
	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok || hooksMap == nil {
		return 0, nil
	}
	for _, ev := range []string{"beforeReadFile", "beforeShellExecution", "beforeMCPExecution", "beforeSubmitPrompt"} {
		entries, ok := hooksMap[ev].([]any)
		if !ok {
			continue
		}
		var kept []any
		for _, e := range entries {
			if isStopbarCursorEntry(e) {
				removed++
				continue
			}
			kept = append(kept, e)
		}
		if len(kept) == 0 {
			delete(hooksMap, ev)
		} else {
			hooksMap[ev] = kept
		}
	}
	if removed == 0 {
		return 0, nil
	}
	return removed, writeJSONAtomic(hooksPath, root)
}

// InstallCodexHooks installs idempotent PreToolUse + UserPromptSubmit hooks into
// ~/.codex/hooks.json (supported natively in Codex CLI v0.117+ / rust-v0.124.0+).
func InstallCodexHooks(hooksPath, binPath string) (backupPath string, err error) {
	root := map[string]any{"hooks": map[string]any{}}
	if raw, err := os.ReadFile(hooksPath); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &root); err != nil {
			return "", fmt.Errorf("parse %s: %w", hooksPath, err)
		}
		backupPath = hooksPath + ".stopbar-bak-" + time.Now().Format("20060102-150405")
		if err := os.WriteFile(backupPath, raw, 0o600); err != nil {
			return "", err
		}
	}
	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok || hooksMap == nil {
		hooksMap = make(map[string]any)
		root["hooks"] = hooksMap
	}
	cmdStr := formatHookCommand(binPath)
	upsertClaudeHook(hooksMap, "PreToolUse", ".*", cmdStr)
	upsertClaudeHook(hooksMap, "PostToolUse", ".*", cmdStr)
	upsertClaudeHook(hooksMap, "UserPromptSubmit", "", cmdStr)
	return backupPath, writeJSONAtomic(hooksPath, root)
}

// UninstallCodexHooks removes only stopbar hook entries from ~/.codex/hooks.json.
func UninstallCodexHooks(hooksPath string) (removed int, err error) {
	return UninstallClaudeCodeHooks(hooksPath)
}

// DetectStatus checks which installed local coding agents have active stopbar hooks.
func DetectStatus(home string) map[string]bool {
	status := map[string]bool{
		"claude_code": false,
		"cursor":      false,
		"codex":       false,
	}
	if raw, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json")); err == nil {
		if strings.Contains(string(raw), "stopbar") && strings.Contains(string(raw), hookCmdSuffix) {
			status["claude_code"] = true
		}
	}
	if raw, err := os.ReadFile(filepath.Join(home, ".cursor", "hooks.json")); err == nil {
		if strings.Contains(string(raw), "stopbar") && strings.Contains(string(raw), hookCmdSuffix) {
			status["cursor"] = true
		}
	}
	if raw, err := os.ReadFile(filepath.Join(home, ".codex", "hooks.json")); err == nil {
		if strings.Contains(string(raw), "stopbar") && strings.Contains(string(raw), hookCmdSuffix) {
			status["codex"] = true
		}
	}
	return status
}

func upsertClaudeHook(hooksMap map[string]any, eventName, matcher, command string) {
	entries, _ := hooksMap[eventName].([]any)
	var kept []any
	for _, e := range entries {
		if !isStopbarClaudeEntry(e) {
			kept = append(kept, e)
		}
	}
	entry := map[string]any{
		"hooks": []any{
			map[string]any{"type": "command", "command": command},
		},
	}
	if matcher != "" {
		entry["matcher"] = matcher
	}
	hooksMap[eventName] = append(kept, entry)
}

func upsertCursorHook(hooksMap map[string]any, eventName, command string) {
	entries, _ := hooksMap[eventName].([]any)
	var kept []any
	for _, e := range entries {
		if !isStopbarCursorEntry(e) {
			kept = append(kept, e)
		}
	}
	hooksMap[eventName] = append(kept, map[string]any{
		"command":    command,
		"failClosed": true,
	})
}

func isStopbarClaudeEntry(entry any) bool {
	em, ok := entry.(map[string]any)
	if !ok {
		return false
	}
	hl, ok := em["hooks"].([]any)
	if !ok {
		return false
	}
	for _, h := range hl {
		hm, ok := h.(map[string]any)
		if !ok {
			continue
		}
		if cmd, ok := hm["command"].(string); ok && strings.Contains(cmd, "stopbar") && strings.Contains(cmd, hookCmdSuffix) {
			return true
		}
	}
	return false
}

func isStopbarCursorEntry(entry any) bool {
	em, ok := entry.(map[string]any)
	if !ok {
		return false
	}
	cmd, ok := em["command"].(string)
	return ok && strings.Contains(cmd, "stopbar") && strings.Contains(cmd, hookCmdSuffix)
}

func writeJSONAtomic(path string, root map[string]any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(out, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
