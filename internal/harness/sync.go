package harness

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/stopbar-dev/stopbar/internal/policy"
)

const (
	mdBegin   = "<!-- BEGIN STOPBAR MANAGED RULES -->"
	mdEnd     = "<!-- END STOPBAR MANAGED RULES -->"
	tomlBegin = "# BEGIN STOPBAR MANAGED MCPS"
	tomlEnd   = "# END STOPBAR MANAGED MCPS"
)

type ApplyResult struct {
	MCPsApplied  int
	RulesApplied int
	FilesTouched []string
}

// ApplyManagedKit safely merges org-approved ManagedMCPs and TeamRules into Claude Code,
// Cursor, and Codex local config files without clobbering personal user servers or rules.
// Creates a one-time .stopbar.bak backup before modifying any existing config file.
func ApplyManagedKit(home string, mcps []policy.ManagedMCP, rules []policy.TeamRule) (ApplyResult, error) {
	var res ApplyResult
	if home == "" || (len(mcps) == 0 && len(rules) == 0) {
		return res, nil
	}

	claudeMCPs := filterMCPs(mcps, "claude-code")
	cursorMCPs := filterMCPs(mcps, "cursor")
	codexMCPs := filterMCPs(mcps, "codex")

	if len(claudeMCPs) > 0 {
		p := filepath.Join(home, ".claude.json")
		changed, err := mergeJSONMCPFile(p, claudeMCPs, "claude-code")
		if err != nil {
			return res, err
		}
		if changed {
			res.FilesTouched = append(res.FilesTouched, p)
		}
	}
	if len(cursorMCPs) > 0 {
		p := filepath.Join(home, ".cursor", "mcp.json")
		changed, err := mergeJSONMCPFile(p, cursorMCPs, "cursor")
		if err != nil {
			return res, err
		}
		if changed {
			res.FilesTouched = append(res.FilesTouched, p)
		}
	}
	if len(codexMCPs) > 0 {
		p := filepath.Join(home, ".codex", "config.toml")
		changed, err := mergeCodexTOMLMCPs(p, codexMCPs)
		if err != nil {
			return res, err
		}
		if changed {
			res.FilesTouched = append(res.FilesTouched, p)
		}
	}
	res.MCPsApplied = len(mcps)

	claudeRules := filterRules(rules, "claude-code")
	cursorRules := filterRules(rules, "cursor")
	codexRules := filterRules(rules, "codex")

	if len(claudeRules) > 0 {
		p := filepath.Join(home, ".claude", "CLAUDE.md")
		changed, err := upsertFencedMarkdown(p, claudeRules)
		if err != nil {
			return res, err
		}
		if changed {
			res.FilesTouched = append(res.FilesTouched, p)
		}
	}
	if len(cursorRules) > 0 {
		p := filepath.Join(home, ".cursor", "rules", "stopbar-team.mdc")
		changed, err := writeCursorMDC(p, cursorRules)
		if err != nil {
			return res, err
		}
		if changed {
			res.FilesTouched = append(res.FilesTouched, p)
		}
	}
	if len(codexRules) > 0 {
		p := filepath.Join(home, ".codex", "AGENTS.md")
		changed, err := upsertFencedMarkdown(p, codexRules)
		if err != nil {
			return res, err
		}
		if changed {
			res.FilesTouched = append(res.FilesTouched, p)
		}
	}
	res.RulesApplied = len(rules)
	return res, nil
}

func filterMCPs(in []policy.ManagedMCP, target string) []policy.ManagedMCP {
	var out []policy.ManagedMCP
	for _, m := range in {
		if strings.TrimSpace(m.Name) == "" {
			continue
		}
		if targetsInclude(m.Targets, target) {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func filterRules(in []policy.TeamRule, target string) []policy.TeamRule {
	var out []policy.TeamRule
	for _, r := range in {
		if strings.TrimSpace(r.Content) == "" {
			continue
		}
		if targetsInclude(r.Targets, target) {
			out = append(out, r)
		}
	}
	return out
}

func targetsInclude(targets []string, want string) bool {
	if len(targets) == 0 {
		return true
	}
	for _, t := range targets {
		if strings.EqualFold(strings.TrimSpace(t), want) {
			return true
		}
	}
	return false
}

func mergeJSONMCPFile(path string, mcps []policy.ManagedMCP, target string) (bool, error) {
	root := make(map[string]any)
	var existingRaw []byte
	if raw, err := os.ReadFile(path); err == nil {
		existingRaw = raw
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &root); err != nil {
				return false, fmt.Errorf("parse %s: %w (refusing to overwrite existing config)", path, err)
			}
		}
	}
	servers, ok := root["mcpServers"].(map[string]any)
	if !ok || servers == nil {
		servers = make(map[string]any)
	}

	for _, m := range mcps {
		entry := map[string]any{
			"_managed_by": "stopbar",
		}
		if m.Transport == "http" || (m.URL != "" && m.Command == "") {
			entry["url"] = m.URL
		} else {
			entry["command"] = m.Command
			if len(m.Args) > 0 {
				entry["args"] = m.Args
			}
		}
		if len(m.EnvVarNames) > 0 {
			envMap := make(map[string]string, len(m.EnvVarNames))
			for _, k := range m.EnvVarNames {
				k = strings.TrimSpace(k)
				if k != "" {
					if target == "cursor" {
						envMap[k] = "${env:" + k + "}"
					} else {
						envMap[k] = "${" + k + "}"
					}
				}
			}
			if len(envMap) > 0 {
				entry["env"] = envMap
			}
		}
		servers[m.Name] = entry
	}
	root["mcpServers"] = servers

	nextRaw, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return false, err
	}
	nextRaw = append(nextRaw, '\n')
	if string(nextRaw) == string(existingRaw) {
		return false, nil
	}
	return true, writeAtomicWithBackup(path, nextRaw)
}

func mergeCodexTOMLMCPs(path string, mcps []policy.ManagedMCP) (bool, error) {
	existing := ""
	if raw, err := os.ReadFile(path); err == nil {
		existing = string(raw)
	}
	var block strings.Builder
	block.WriteString(tomlBegin + "\n")
	for _, m := range mcps {
		fmt.Fprintf(&block, "[mcp_servers.%q]\n", m.Name)
		if m.Transport == "http" || (m.URL != "" && m.Command == "") {
			fmt.Fprintf(&block, "url = %s\n", strconv.Quote(m.URL))
		} else {
			fmt.Fprintf(&block, "command = %s\n", strconv.Quote(m.Command))
			if len(m.Args) > 0 {
				quoted := make([]string, len(m.Args))
				for i, a := range m.Args {
					quoted[i] = strconv.Quote(a)
				}
				fmt.Fprintf(&block, "args = [%s]\n", strings.Join(quoted, ", "))
			}
		}
		if len(m.EnvVarNames) > 0 {
			var cleanVars []string
			for _, k := range m.EnvVarNames {
				k = strings.TrimSpace(k)
				if k != "" {
					cleanVars = append(cleanVars, strconv.Quote(k))
				}
			}
			if len(cleanVars) > 0 {
				fmt.Fprintf(&block, "env_vars = [%s]\n", strings.Join(cleanVars, ", "))
			}
		}
		block.WriteByte('\n')
	}
	block.WriteString(tomlEnd)

	next := replaceOrAppendBlock(existing, tomlBegin, tomlEnd, block.String())
	if next == existing {
		return false, nil
	}
	return true, writeAtomicWithBackup(path, []byte(next))
}

func upsertFencedMarkdown(path string, rules []policy.TeamRule) (bool, error) {
	existing := ""
	if raw, err := os.ReadFile(path); err == nil {
		existing = string(raw)
	}
	var block strings.Builder
	block.WriteString(mdBegin + "\n")
	block.WriteString("## Team Engineering & Security Rules (Managed by Stopbar)\n\n")
	for _, r := range rules {
		if strings.TrimSpace(r.Title) != "" {
			fmt.Fprintf(&block, "### %s\n\n", strings.TrimSpace(r.Title))
		}
		block.WriteString(strings.TrimSpace(r.Content) + "\n\n")
	}
	block.WriteString(mdEnd)

	next := replaceOrAppendBlock(existing, mdBegin, mdEnd, block.String())
	if next == existing {
		return false, nil
	}
	return true, writeAtomicWithBackup(path, []byte(next))
}

func writeCursorMDC(path string, rules []policy.TeamRule) (bool, error) {
	existing := ""
	if raw, err := os.ReadFile(path); err == nil {
		existing = string(raw)
	}
	var b strings.Builder
	b.WriteString("---\ndescription: Team engineering and security rules synced by Stopbar\nalwaysApply: true\n---\n\n")
	for _, r := range rules {
		if strings.TrimSpace(r.Title) != "" {
			fmt.Fprintf(&b, "## %s\n\n", strings.TrimSpace(r.Title))
		}
		b.WriteString(strings.TrimSpace(r.Content) + "\n\n")
	}
	next := b.String()
	if next == existing {
		return false, nil
	}
	return true, writeAtomicWithBackup(path, []byte(next))
}

func replaceOrAppendBlock(existing, begin, end, block string) string {
	bIdx := strings.Index(existing, begin)
	eIdx := strings.Index(existing, end)
	if bIdx >= 0 && eIdx > bIdx {
		before := existing[:bIdx]
		after := existing[eIdx+len(end):]
		return before + block + after
	}
	trimmed := strings.TrimRight(existing, "\n")
	if trimmed == "" {
		return block + "\n"
	}
	return trimmed + "\n\n" + block + "\n"
}

func writeAtomicWithBackup(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		bak := path + ".stopbar.bak"
		if _, err := os.Stat(bak); os.IsNotExist(err) {
			if orig, rErr := os.ReadFile(path); rErr == nil {
				_ = os.WriteFile(bak, orig, 0o600)
			}
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, content, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
