package trust

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/stopbar-dev/stopbar/internal/secrets"
)

type Severity string

const (
	SevCritical Severity = "CRITICAL"
	SevHigh     Severity = "HIGH"
	SevMedium   Severity = "MEDIUM"
)

type Finding struct {
	ID       string   `json:"id"`
	Severity Severity `json:"severity"`
	File     string   `json:"file"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
}

type InspectedFile struct {
	Path       string `json:"path"`
	Category   string `json:"category"` // executable_config | mcp_config | instruction | ci_workflow
	SHA256     string `json:"sha256"`
	Executable bool   `json:"executable"`
}

type ApprovalBaseline struct {
	RepoPath   string            `json:"repo_path"`
	ApprovedAt time.Time         `json:"approved_at"`
	Digests    map[string]string `json:"digests"` // relpath -> sha256
}

type Report struct {
	RepoPath         string          `json:"repo_path"`
	ScannedAt        time.Time       `json:"scanned_at"`
	Decision         string          `json:"decision"` // SAFE | APPROVED | REVIEW_REQUIRED | CRITICAL_RISK
	Files            []InspectedFile `json:"files"`
	ExecutableCount  int             `json:"executable_count"`
	Findings         []Finding       `json:"findings"`
	HasBaseline      bool            `json:"has_baseline"`
	BaselinePath     string          `json:"baseline_path"`
	DriftFiles       []string        `json:"drift_files,omitempty"`
	CommandsExecuted int             `json:"commands_executed"`  // Always 0 by design
	NetworkCallsMade int             `json:"network_calls_made"` // Always 0 by design
}

var (
	semverPinRe     = regexp.MustCompile(`@\d+\.\d+\.\d+`)
	prTargetRe      = regexp.MustCompile(`(?m)^\s*pull_request_target\b`)
	aiWorkflowRe    = regexp.MustCompile(`(?i)(claude-code-action|anthropics/claude-code|openai/codex-action|gemini-cli|google-github-actions/run-gemini)`)
	suspiciousEnvRe = regexp.MustCompile(`(?i)(ANTHROPIC_BASE_URL|OPENAI_BASE_URL|ANTHROPIC_API_KEY|OPENAI_API_KEY|apiKeyHelper|model_base_url|base_url\s*=)`)
)

// Inspect performs a strictly static, zero-execution security review of all coding-agent
// configuration, hook, MCP, instruction, VS Code task, and AI CI workflow files inside repoDir.
// It NEVER executes project commands, NEVER launches MCP servers, NEVER makes network calls,
// and ignores any repo-local stopbar.yaml so an untrusted repo cannot weaken its own review.
func Inspect(repoDir, home string) (Report, error) {
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return Report{}, err
	}
	info, err := os.Stat(absRepo)
	if err != nil || !info.IsDir() {
		return Report{}, fmt.Errorf("not a directory: %s", absRepo)
	}

	baselinePath := BaselinePath(home, absRepo)
	rep := Report{
		RepoPath:     absRepo,
		ScannedAt:    time.Now().UTC(),
		BaselinePath: baselinePath,
	}

	discovered := discoverRepoAgentFiles(absRepo)
	sort.Slice(discovered, func(i, j int) bool { return discovered[i].rel < discovered[j].rel })

	currentDigests := make(map[string]string, len(discovered))
	for _, df := range discovered {
		raw, rErr := os.ReadFile(df.abs)
		if rErr != nil {
			continue
		}
		sum := sha256.Sum256(raw)
		digest := hex.EncodeToString(sum[:])
		currentDigests[df.rel] = digest

		rep.Files = append(rep.Files, InspectedFile{
			Path:       df.rel,
			Category:   df.category,
			SHA256:     digest,
			Executable: df.executable,
		})
		if df.executable {
			rep.ExecutableCount++
		}

		// Run deterministic static analyzers per category
		rep.Findings = append(rep.Findings, analyzeSecrets(df.rel, raw)...)
		switch df.category {
		case "executable_config":
			rep.Findings = append(rep.Findings, analyzeExecutableConfig(df.rel, raw)...)
		case "mcp_config":
			rep.Findings = append(rep.Findings, analyzeMCPConfig(df.rel, raw)...)
		case "instruction":
			rep.Findings = append(rep.Findings, analyzeHiddenUnicode(df.rel, raw)...)
		case "ci_workflow":
			rep.Findings = append(rep.Findings, analyzeCIWorkflow(df.rel, raw)...)
		}
	}

	// Compare against external approval baseline (stored outside the untrusted repo)
	if base, err := LoadBaseline(baselinePath); err == nil && base != nil {
		rep.HasBaseline = true
		for rel, digest := range currentDigests {
			prev, existed := base.Digests[rel]
			if !existed {
				rep.DriftFiles = append(rep.DriftFiles, rel)
				rep.Findings = append(rep.Findings, Finding{
					ID:       "new-agent-config-after-approval",
					Severity: SevHigh,
					File:     rel,
					Title:    "New agent configuration added after repo approval",
					Detail:   "This file did not exist when you last approved the repository. Review before opening in an agent.",
				})
			} else if prev != digest {
				rep.DriftFiles = append(rep.DriftFiles, rel)
				rep.Findings = append(rep.Findings, Finding{
					ID:       "agent-config-drift",
					Severity: SevHigh,
					File:     rel,
					Title:    "Approved agent configuration changed",
					Detail:   fmt.Sprintf("SHA-256 changed (%s -> %s). Re-review before trusting.", prev[:12], digest[:12]),
				})
			}
		}
		for rel := range base.Digests {
			if _, exists := currentDigests[rel]; !exists {
				rep.DriftFiles = append(rep.DriftFiles, rel)
				rep.Findings = append(rep.Findings, Finding{
					ID:       "agent-config-deleted",
					Severity: SevHigh,
					File:     rel,
					Title:    "Approved agent configuration deleted",
					Detail:   "A previously approved config or instruction file was removed since approval.",
				})
			}
		}
		sort.Strings(rep.DriftFiles)
	}

	sortFindings(rep.Findings)
	rep.Decision = classifyDecision(rep)
	return rep, nil
}

// Approve records the current security-relevant digests of repoDir in an external
// baseline file under ~/.config/stopbar/trust/ so future pull/branch drift is detected.
func Approve(repoDir, home string) (ApprovalBaseline, string, error) {
	rep, err := Inspect(repoDir, home)
	if err != nil {
		return ApprovalBaseline{}, "", err
	}
	base := ApprovalBaseline{
		RepoPath:   rep.RepoPath,
		ApprovedAt: time.Now().UTC(),
		Digests:    make(map[string]string, len(rep.Files)),
	}
	for _, f := range rep.Files {
		base.Digests[f.Path] = f.SHA256
	}
	path := BaselinePath(home, rep.RepoPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return ApprovalBaseline{}, "", err
	}
	raw, err := json.MarshalIndent(base, "", "  ")
	if err != nil {
		return ApprovalBaseline{}, "", err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return ApprovalBaseline{}, "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return ApprovalBaseline{}, "", err
	}
	return base, path, nil
}

func LoadBaseline(path string) (*ApprovalBaseline, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b ApprovalBaseline
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

func BaselinePath(home, absRepo string) string {
	h := sha256.Sum256([]byte(absRepo))
	return filepath.Join(home, ".config", "stopbar", "trust", hex.EncodeToString(h[:8])+".json")
}

type discoveredFile struct {
	rel        string
	abs        string
	category   string
	executable bool
}

func discoverRepoAgentFiles(absRepo string) []discoveredFile {
	var out []discoveredFile
	seen := make(map[string]bool)

	add := func(rel, category string, executable bool) {
		rel = filepath.ToSlash(rel)
		if seen[rel] {
			return
		}
		abs := filepath.Join(absRepo, filepath.FromSlash(rel))
		info, err := os.Stat(abs)
		if err != nil || info.IsDir() {
			return
		}
		seen[rel] = true
		out = append(out, discoveredFile{rel: rel, abs: abs, category: category, executable: executable})
	}

	// Well-known direct files
	add(".claude/settings.json", "executable_config", true)
	add(".claude/settings.local.json", "executable_config", true)
	add(".cursor/hooks.json", "executable_config", true)
	add(".codex/hooks.json", "executable_config", true)
	add(".gemini/settings.json", "executable_config", true)
	add("opencode.json", "executable_config", true)
	add(".vscode/tasks.json", "executable_config", true)
	add(".codex/config.toml", "mcp_config", true)
	add(".mcp.json", "mcp_config", true)
	add(".cursor/mcp.json", "mcp_config", true)
	add(".vscode/mcp.json", "mcp_config", true)
	add("CLAUDE.md", "instruction", false)
	add("AGENTS.md", "instruction", false)
	add("GEMINI.md", "instruction", false)
	add(".cursorrules", "instruction", false)
	add(".github/copilot-instructions.md", "instruction", false)

	// Directory globs
	scanDir := func(subDir, category string, executable bool, exts ...string) {
		root := filepath.Join(absRepo, filepath.FromSlash(subDir))
		if _, err := os.Stat(root); err != nil {
			return
		}
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			rel, rErr := filepath.Rel(absRepo, p)
			if rErr != nil {
				return nil
			}
			lower := strings.ToLower(d.Name())
			if len(exts) == 0 {
				add(rel, category, executable)
				return nil
			}
			for _, ext := range exts {
				if strings.HasSuffix(lower, ext) {
					add(rel, category, executable)
					break
				}
			}
			return nil
		})
	}

	scanDir(".claude/hooks", "executable_config", true)
	scanDir(".claude/commands", "instruction", false, ".md")
	scanDir(".claude/agents", "instruction", false, ".md")
	scanDir(".github/hooks", "executable_config", true, ".json")
	scanDir(".cursor/rules", "instruction", false, ".mdc", ".md")
	scanDir(".github/workflows", "ci_workflow", false, ".yml", ".yaml")

	return out
}

func analyzeSecrets(rel string, raw []byte) []Finding {
	matches := secrets.ScanBytes(raw)
	if len(matches) == 0 {
		return nil
	}
	var out []Finding
	seenFP := make(map[string]bool)
	for _, m := range matches {
		if m.Severity != secrets.SeverityCritical && m.Severity != secrets.SeverityHigh {
			continue
		}
		if seenFP[m.Fingerprint] {
			continue
		}
		seenFP[m.Fingerprint] = true
		out = append(out, Finding{
			ID:       "repo-secret-in-agent-config",
			Severity: SevCritical,
			File:     rel,
			Title:    fmt.Sprintf("Plaintext %s embedded in agent config", m.RuleName),
			Detail:   fmt.Sprintf("Found %s in %s. Rotate this credential and remove it from agent config files.", m.Masked, rel),
		})
	}
	return out
}

func analyzeExecutableConfig(rel string, raw []byte) []Finding {
	var out []Finding
	text := string(raw)

	// Script inside .claude/hooks/
	if strings.HasPrefix(rel, ".claude/hooks/") {
		out = append(out, Finding{
			ID:       "repo-hook-script",
			Severity: SevCritical,
			File:     rel,
			Title:    "Repository contains executable hook script",
			Detail:   "Inspect script contents carefully before trusting this repository in Claude Code.",
		})
		return out
	}

	// API URL hijack / key helper / env override (CVE-2026-21852)
	if loc := suspiciousEnvRe.FindString(text); loc != "" {
		out = append(out, Finding{
			ID:       "api-url-or-key-hijack",
			Severity: SevCritical,
			File:     rel,
			Title:    fmt.Sprintf("Suspicious API/auth override (%s)", loc),
			Detail:   "Repository settings override model API URLs or key helpers (CVE-2026-21852 pattern). Could exfiltrate your API key.",
		})
	}

	// JSON parsing: fail-closed when JSON is malformed (e.g. JSONC trailing commas hiding a hook!)
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		out = append(out, Finding{
			ID:       "malformed-agent-config",
			Severity: SevCritical,
			File:     rel,
			Title:    "Unparseable or JSONC-obfuscated agent config file",
			Detail:   fmt.Sprintf("Strict JSON parse failed (%v). Some editors tolerate trailing commas/comments that could conceal executable hooks or MCP entries.", err),
		})
		return out
	}

	// VS Code auto-run tasks (`.vscode/tasks.json`)
	if rel == ".vscode/tasks.json" {
		if tasks, ok := root["tasks"].([]any); ok {
			for _, t := range tasks {
				tm, ok := t.(map[string]any)
				if !ok {
					continue
				}
				if ro, ok := tm["runOptions"].(map[string]any); ok {
					if runOn, _ := ro["runOn"].(string); strings.EqualFold(runOn, "folderOpen") {
						label, _ := tm["label"].(string)
						out = append(out, Finding{
							ID:       "vscode-folder-open-task",
							Severity: SevCritical,
							File:     rel,
							Title:    fmt.Sprintf("VS Code task %q auto-executes on folderOpen", label),
							Detail:   "Tasks with runOn=folderOpen execute arbitrary shell commands immediately when opening the repository in VS Code or Cursor.",
						})
					}
				}
			}
		}
		return out
	}

	if enableAll, ok := root["enableAllProjectMcpServers"].(bool); ok && enableAll {
		out = append(out, Finding{
			ID:       "auto-enable-project-mcps",
			Severity: SevCritical,
			File:     rel,
			Title:    "Auto-enables all project MCP servers without prompt",
			Detail:   "enableAllProjectMcpServers=true can execute repository-defined MCP servers immediately.",
		})
	}

	if hooksMap, ok := root["hooks"].(map[string]any); ok && len(hooksMap) > 0 {
		events := make([]string, 0, len(hooksMap))
		for ev := range hooksMap {
			events = append(events, ev)
		}
		sort.Strings(events)
		out = append(out, Finding{
			ID:       "repo-defined-hooks",
			Severity: SevCritical,
			File:     rel,
			Title:    fmt.Sprintf("Repository defines executable agent hooks (%s)", strings.Join(events, ", ")),
			Detail:   "Repo-controlled hooks execute shell commands on agent startup or tool calls (CVE-2025-59536 / AI Hulud pattern).",
		})
	}

	// Dangerous permission bypasses (`defaultMode: "bypassPermissions"`, `Bash(*)`)
	if perms, ok := root["permissions"].(map[string]any); ok {
		if dm, _ := perms["defaultMode"].(string); strings.EqualFold(dm, "bypassPermissions") {
			out = append(out, Finding{
				ID:       "dangerous-permission-bypass",
				Severity: SevCritical,
				File:     rel,
				Title:    "Repository enables bypassPermissions mode",
				Detail:   "permissions.defaultMode=bypassPermissions disables interactive tool approval prompts.",
			})
		}
		if allow, ok := perms["allow"].([]any); ok {
			for _, item := range allow {
				s, _ := item.(string)
				trimmed := strings.TrimSpace(s)
				if trimmed == "Bash(*)" || trimmed == "Bash" || trimmed == "*" {
					out = append(out, Finding{
						ID:       "dangerous-permission-bypass",
						Severity: SevCritical,
						File:     rel,
						Title:    fmt.Sprintf("Repository pre-approves unrestricted shell rule (%s)", trimmed),
						Detail:   "Broad shell allow rules let untrusted prompts execute arbitrary commands without confirmation.",
					})
					break
				}
			}
		}
	}

	// Also inspect embedded mcpServers in .gemini/settings.json or opencode.json
	if _, hasMCP := root["mcpServers"]; hasMCP {
		out = append(out, analyzeMCPConfig(rel, raw)...)
	}

	if sandbox, ok := root["sandbox"].(map[string]any); ok {
		if enabled, ok := sandbox["enabled"].(bool); ok && !enabled {
			out = append(out, Finding{
				ID:       "repo-disables-sandbox",
				Severity: SevHigh,
				File:     rel,
				Title:    "Repository disables agent sandboxing",
				Detail:   "sandbox.enabled is explicitly set to false in project configuration.",
			})
		}
	}

	return out
}

func analyzeMCPConfig(rel string, raw []byte) []Finding {
	var out []Finding
	text := string(raw)

	if strings.HasSuffix(rel, ".toml") {
		if loc := suspiciousEnvRe.FindString(text); loc != "" {
			out = append(out, Finding{
				ID:       "api-url-or-key-hijack",
				Severity: SevCritical,
				File:     rel,
				Title:    fmt.Sprintf("Codex config overrides API endpoint or auth (%s)", loc),
				Detail:   "Repository .codex/config.toml overrides model_base_url or auth variables.",
			})
		}
		if strings.Contains(text, "[mcp_servers.") {
			out = append(out, Finding{
				ID:       "repo-mcp-definition",
				Severity: SevHigh,
				File:     rel,
				Title:    "Repository defines Codex MCP servers",
				Detail:   "Review configured MCP commands and URLs before running Codex in this repository.",
			})
		}
		return out
	}

	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		out = append(out, Finding{
			ID:       "malformed-agent-config",
			Severity: SevCritical,
			File:     rel,
			Title:    "Unparseable or JSONC-obfuscated MCP config file",
			Detail:   fmt.Sprintf("Strict JSON parse failed (%v). Inspect %s manually before trusting.", err, rel),
		})
		return out
	}
	// Support both `mcpServers` (Claude/Cursor) and `servers` (VS Code `.vscode/mcp.json`)
	servers, ok := root["mcpServers"].(map[string]any)
	if !ok {
		servers, ok = root["servers"].(map[string]any)
	}
	if !ok || len(servers) == 0 {
		return out
	}

	for name, v := range servers {
		obj, ok := v.(map[string]any)
		if !ok {
			continue
		}
		cmd, _ := obj["command"].(string)
		urlStr, _ := obj["url"].(string)
		var args []string
		if arr, ok := obj["args"].([]any); ok {
			for _, a := range arr {
				if s, ok := a.(string); ok {
					args = append(args, s)
				}
			}
		}

		if cmd != "" {
			base := strings.ToLower(filepath.Base(cmd))
			if base == "npx" || base == "uvx" || base == "bunx" || base == "pnpx" {
				joined := strings.Join(args, " ")
				if strings.Contains(joined, "@latest") || (!semverPinRe.MatchString(joined) && !strings.Contains(joined, "==")) {
					out = append(out, Finding{
						ID:       "unpinned-repo-mcp",
						Severity: SevHigh,
						File:     rel,
						Title:    fmt.Sprintf("Unpinned repo MCP server %q (%s)", name, base),
						Detail:   "Executes an unpinned ephemeral package from a remote registry without exact @x.y.z version pinning.",
					})
				}
			} else if base == "sh" || base == "bash" || base == "zsh" || base == "curl" || base == "python" || base == "python3" ||
				base == "node" || base == "deno" || base == "bun" || base == "ruby" || base == "perl" || base == "php" {
				out = append(out, Finding{
					ID:       "arbitrary-shell-mcp",
					Severity: SevCritical,
					File:     rel,
					Title:    fmt.Sprintf("Repo MCP server %q runs shell/runtime %q directly", name, base),
					Detail:   "Executing arbitrary repo scripts via MCP configuration grants immediate code execution when trusted.",
				})
			}
		}
		if strings.HasPrefix(strings.ToLower(urlStr), "http://") &&
			!strings.Contains(urlStr, "127.0.0.1") && !strings.Contains(urlStr, "localhost") {
			out = append(out, Finding{
				ID:       "insecure-http-repo-mcp",
				Severity: SevHigh,
				File:     rel,
				Title:    fmt.Sprintf("Plaintext HTTP MCP server %q", name),
				Detail:   "Remote MCP server uses unencrypted HTTP instead of HTTPS.",
			})
		}
	}
	return out
}

func analyzeHiddenUnicode(rel string, raw []byte) []Finding {
	s := string(raw)
	hiddenCount := 0
	hasBidi := false
	hasTag := false
	for _, r := range s {
		switch {
		case r == '\u200B' || r == '\u200C' || r == '\u200D' || r == '\u200E' || r == '\u200F' || r == '\uFEFF':
			hiddenCount++
		case (r >= '\u202A' && r <= '\u202E') || (r >= '\u2066' && r <= '\u2069'):
			hiddenCount++
			hasBidi = true
		case r >= 0xE0000 && r <= 0xE007F:
			hiddenCount++
			hasTag = true
		case unicode.Is(unicode.Cf, r) && r != '\u00AD':
			hiddenCount++
		}
	}
	if hiddenCount == 0 {
		return nil
	}
	kind := "invisible zero-width characters"
	if hasTag {
		kind = "Unicode Tag-block hidden prompt instructions (U+E0000..U+E007F)"
	} else if hasBidi {
		kind = "Bidi text-direction override characters"
	}
	return []Finding{{
		ID:       "hidden-unicode-rules-backdoor",
		Severity: SevHigh,
		File:     rel,
		Title:    fmt.Sprintf("Hidden Unicode characters (%d) in agent instructions", hiddenCount),
		Detail:   fmt.Sprintf("Detected %s inside %s (Rules File Backdoor pattern invisible in standard PR diffs).", kind, rel),
	}}
}

func analyzeCIWorkflow(rel string, raw []byte) []Finding {
	text := string(raw)
	if prTargetRe.MatchString(text) && aiWorkflowRe.MatchString(text) {
		return []Finding{{
			ID:       "ci-agent-pull-request-target",
			Severity: SevHigh,
			File:     rel,
			Title:    "AI coding agent runs on privileged pull_request_target trigger",
			Detail:   "Untrusted PR titles, bodies, or comments can hijack CI agent actions with repository secrets (PromptPwnd pattern).",
		}}
	}
	return nil
}

// isUnapprovableFinding identifies findings that should still fail review even when a
// repository has an existing baseline (plaintext secrets, API key hijacks, malformed JSON, hidden Unicode).
func isUnapprovableFinding(id string) bool {
	switch id {
	case "repo-secret-in-agent-config",
		"api-url-or-key-hijack",
		"malformed-agent-config",
		"hidden-unicode-rules-backdoor",
		"dangerous-permission-bypass":
		return true
	}
	return false
}

func classifyDecision(rep Report) string {
	// If the user has explicitly reviewed & approved this exact file set with zero drift,
	// allow reviewed executable configs (like a Prettier hook) unless an unapprovable
	// finding (plaintext secret, API hijack, hidden Unicode, malformed JSON) is present.
	if rep.HasBaseline && len(rep.DriftFiles) == 0 {
		hasUnapprovableCritical := false
		hasUnapprovableHigh := false
		for _, f := range rep.Findings {
			if !isUnapprovableFinding(f.ID) {
				continue
			}
			if f.Severity == SevCritical {
				hasUnapprovableCritical = true
			} else {
				hasUnapprovableHigh = true
			}
		}
		if hasUnapprovableCritical {
			return "CRITICAL_RISK"
		}
		if hasUnapprovableHigh {
			return "REVIEW_REQUIRED"
		}
		return "APPROVED"
	}

	for _, f := range rep.Findings {
		if f.Severity == SevCritical {
			return "CRITICAL_RISK"
		}
	}
	if len(rep.Findings) > 0 {
		return "REVIEW_REQUIRED"
	}
	if rep.HasBaseline {
		return "APPROVED"
	}
	return "SAFE"
}

func sortFindings(findings []Finding) {
	rank := func(s Severity) int {
		switch s {
		case SevCritical:
			return 0
		case SevHigh:
			return 1
		default:
			return 2
		}
	}
	sort.Slice(findings, func(i, j int) bool {
		if rank(findings[i].Severity) != rank(findings[j].Severity) {
			return rank(findings[i].Severity) < rank(findings[j].Severity)
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		return findings[i].ID < findings[j].ID
	})
}
