package policy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Policy defines declarative guardrails synced from stopbar-cloud or committed in stopbar.yaml.
type Policy struct {
	Version         int              `json:"version"`
	PolicyID        string           `json:"policy_id,omitempty"`
	OrgName         string           `json:"org_name,omitempty"`
	HookMode        string           `json:"hook_mode"` // enforce | audit
	BlockedPaths    []string         `json:"blocked_paths"`
	AllowedPaths    []string         `json:"allowed_paths"`
	BlockedCommands []string         `json:"blocked_commands"`
	CustomDetectors []CustomDetector `json:"custom_detectors,omitempty"`
	MCP             MCPPolicy        `json:"mcp"`
	ManagedMCPs     []ManagedMCP     `json:"managed_mcps,omitempty"`
	TeamRules       []TeamRule       `json:"team_rules,omitempty"`
}

type ManagedMCP struct {
	Name        string   `json:"name"`
	Transport   string   `json:"transport"` // stdio | http
	Command     string   `json:"command,omitempty"`
	Args        []string `json:"args,omitempty"`
	URL         string   `json:"url,omitempty"`
	EnvVarNames []string `json:"env_var_names,omitempty"` // env var NAMES only, never secret values
	PinnedHash  string   `json:"pinned_hash,omitempty"`
	Targets     []string `json:"targets,omitempty"` // claude-code | cursor | codex
}

type TeamRule struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Content string   `json:"content"`
	Targets []string `json:"targets,omitempty"` // claude-code | cursor | codex
}

type CustomDetector struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Severity string `json:"severity"` // CRITICAL | HIGH | MEDIUM
	Pattern  string `json:"pattern"`
}

type MCPPolicy struct {
	RequirePinnedPackages bool              `json:"require_pinned_packages"`
	BlockToxicCombos      bool              `json:"block_toxic_combos"`
	AllowedServers        []AllowedMCP      `json:"allowed_servers,omitempty"`
	BlockedServers        []string          `json:"blocked_servers,omitempty"`
	PinnedHashes          map[string]string `json:"pinned_hashes,omitempty"`
}

type AllowedMCP struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256,omitempty"`
}

func Default() Policy {
	return Policy{
		Version:  1,
		HookMode: "enforce",
		BlockedPaths: []string{
			".env",
			".env.*",
			"*.pem",
			"*.key",
			"id_rsa",
			"id_ed25519",
			"credentials",
			".netrc",
			".npmrc",
			".pypirc",
			"auth.json",
		},
		AllowedPaths: []string{
			".env.example",
			".env.sample",
			".env.template",
			"cert.pem",
			"ca-cert.pem",
			"cacert.pem",
			"fullchain.pem",
			"chain.pem",
			"public.pem",
		},
		BlockedCommands: []string{
			`\bdoppler\s+secrets\b`,
			`\bop\s+(?:read|item\s+get)\b`,
			`\bvault\s+kv\s+get\b`,
			`\baws\s+(?:secretsmanager\s+get-secret-value|ssm\s+get-parameters?(?:-by-path)?)\b`,
			`\bkubectl\s+get\s+secrets?\s+[^\n]*(?:-o\s*=?\s*|--output\s*=?\s*)(?:yaml|json|go-template|jsonpath)`,
			`(?i)\bprintenv\b`,
			`(?:^|[;&|(]\s*|(?:bash|sh|zsh)\s+-[a-z]*c\s+["']?)(?:/usr/bin/|/bin/|command\s+)?env(?:\s*$|\s*[|>;)"'])`,
			`(?:^|[;&|(]\s*)set(?:\s*$|\s*[|>;)])`,
			`(?:^|[;&|(]\s*)(?:export\s+-p|declare\s+-[a-zA-Z]*[xp]|typeset\s+-[a-zA-Z]*[xp])\b`,
			`\bgh\s+auth\s+token\b`,
			`\baws\s+configure\s+export-credentials\b`,
			`\bgcloud\s+auth\s+print-(?:access|identity)-token\b`,
			`\b(?:grep|rg|ag)\s+[^\n]*(?:-[a-zA-Z]*[rR]|--recursive)[^\n]*(?:\.env\b|\b(?:API_KEY|SECRET_KEY|PRIVATE_KEY|ACCESS_TOKEN|PASSWORD|KEY|SECRET|TOKEN)\b["']?(?:\s+(?:\.|~|/|\$HOME)(?:\s|$)|\s*$))`,
			`\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|-r\s+-f|-f\s+-r)(?:\s+--)?\s+["']?(?:/\*?|~/?|\$HOME(?:/\*)?|\$\{HOME\}(?:/\*)?)["']?(?:\s|$)`,
			`\bterraform\b[^\n]*\bdestroy\b`,
			`\bgit\s+push(?:\s+[^\n]*)?\s+(?:--force(?:\s|$)|-[a-zA-Z]*f(?:\s|$)|\+[A-Za-z0-9_./-]+)`,
			`(?i)\bDROP\s+(?:DATABASE|SCHEMA)\b`,
			`\bstopbar\s+hook\s+uninstall\b`,
		},
		MCP: MCPPolicy{
			RequirePinnedPackages: true,
			BlockToxicCombos:      false,
		},
	}
}

func DefaultUserPolicyPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "stopbar", "policy.yaml")
}

// LoadEffective merges Default() + org-synced policy (~/.config/stopbar/policy.yaml)
// + optional repo-local ./stopbar.yaml (repo policy can only ADD restrictions, never weaken org policy).
func LoadEffective(repoDir string) Policy {
	eff := Default()
	if orgPol, err := LoadFile(DefaultUserPolicyPath()); err == nil {
		eff = mergePolicy(eff, orgPol, true)
	}
	if repoDir != "" {
		if repoPol, err := LoadFile(filepath.Join(repoDir, "stopbar.yaml")); err == nil {
			eff = mergePolicy(eff, repoPol, false)
		}
	}
	return eff
}

func mergePolicy(base, overlay Policy, allowModeOverride bool) Policy {
	out := base
	if overlay.PolicyID != "" {
		out.PolicyID = overlay.PolicyID
	}
	if overlay.OrgName != "" {
		out.OrgName = overlay.OrgName
	}
	if allowModeOverride && (overlay.HookMode == "enforce" || overlay.HookMode == "audit") {
		out.HookMode = overlay.HookMode
	}
	out.BlockedPaths = appendUnique(out.BlockedPaths, overlay.BlockedPaths)
	if allowModeOverride && len(overlay.AllowedPaths) > 0 {
		out.AllowedPaths = appendUnique(out.AllowedPaths, overlay.AllowedPaths)
	}
	out.BlockedCommands = appendUnique(out.BlockedCommands, overlay.BlockedCommands)
	out.CustomDetectors = append(out.CustomDetectors, overlay.CustomDetectors...)
	if overlay.MCP.RequirePinnedPackages {
		out.MCP.RequirePinnedPackages = true
	}
	if overlay.MCP.BlockToxicCombos {
		out.MCP.BlockToxicCombos = true
	}
	out.MCP.BlockedServers = appendUnique(out.MCP.BlockedServers, overlay.MCP.BlockedServers)
	if allowModeOverride {
		if len(overlay.MCP.AllowedServers) > 0 {
			out.MCP.AllowedServers = append(out.MCP.AllowedServers, overlay.MCP.AllowedServers...)
		}
		if len(overlay.MCP.PinnedHashes) > 0 {
			if out.MCP.PinnedHashes == nil {
				out.MCP.PinnedHashes = make(map[string]string)
			}
			for k, v := range overlay.MCP.PinnedHashes {
				out.MCP.PinnedHashes[k] = v
			}
		}
		if len(overlay.ManagedMCPs) > 0 {
			out.ManagedMCPs = append([]ManagedMCP(nil), overlay.ManagedMCPs...)
		}
		if len(overlay.TeamRules) > 0 {
			out.TeamRules = append([]TeamRule(nil), overlay.TeamRules...)
		}
	} else if len(overlay.MCP.PinnedHashes) > 0 {
		// Repo-local policy may add pins for previously unpinned servers, never overwrite org pins.
		if out.MCP.PinnedHashes == nil {
			out.MCP.PinnedHashes = make(map[string]string)
		}
		for k, v := range overlay.MCP.PinnedHashes {
			if _, exists := out.MCP.PinnedHashes[k]; !exists {
				out.MCP.PinnedHashes[k] = v
			}
		}
	}
	return out
}

// LoadFile parses either JSON or clean YAML stopbar.yaml with zero external dependencies.
func LoadFile(path string) (Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return Default(), nil
	}
	if strings.HasPrefix(trimmed, "{") {
		var p Policy
		if err := json.Unmarshal([]byte(trimmed), &p); err != nil {
			return Policy{}, err
		}
		return p, nil
	}
	return ParseYAML(trimmed)
}

// ParseYAML parses the clean stopbar.yaml subset using zero third-party deps.
func ParseYAML(src string) (Policy, error) {
	p := Policy{Version: 1, HookMode: "enforce"}
	sc := bufio.NewScanner(strings.NewReader(src))
	section := ""
	subSection := ""
	var curDetector *CustomDetector

	flushDetector := func() {
		if curDetector != nil && curDetector.Pattern != "" {
			if curDetector.ID == "" {
				curDetector.ID = "custom-detector"
			}
			if curDetector.Name == "" {
				curDetector.Name = curDetector.ID
			}
			if curDetector.Severity == "" {
				curDetector.Severity = "HIGH"
			}
			p.CustomDetectors = append(p.CustomDetectors, *curDetector)
		}
		curDetector = nil
	}

	for sc.Scan() {
		rawLine := sc.Text()
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " "))

		if indent == 0 {
			flushDetector()
			subSection = ""
			k, v := splitKV(trimmed)
			switch k {
			case "policy_id":
				p.PolicyID = unquote(v)
				section = ""
			case "org_name":
				p.OrgName = unquote(v)
				section = ""
			case "hook_mode":
				p.HookMode = unquote(v)
				section = ""
			case "blocked_paths", "allowed_paths", "blocked_commands", "custom_detectors", "mcp":
				section = k
			default:
				section = ""
			}
			continue
		}

		switch section {
		case "blocked_paths":
			if strings.HasPrefix(trimmed, "- ") {
				p.BlockedPaths = append(p.BlockedPaths, unquote(strings.TrimPrefix(trimmed, "- ")))
			}
		case "allowed_paths":
			if strings.HasPrefix(trimmed, "- ") {
				p.AllowedPaths = append(p.AllowedPaths, unquote(strings.TrimPrefix(trimmed, "- ")))
			}
		case "blocked_commands":
			if strings.HasPrefix(trimmed, "- ") {
				p.BlockedCommands = append(p.BlockedCommands, unquote(strings.TrimPrefix(trimmed, "- ")))
			}
		case "custom_detectors":
			if strings.HasPrefix(trimmed, "- ") {
				flushDetector()
				curDetector = &CustomDetector{}
				k, v := splitKV(strings.TrimPrefix(trimmed, "- "))
				assignDetectorField(curDetector, k, v)
			} else if curDetector != nil {
				k, v := splitKV(trimmed)
				assignDetectorField(curDetector, k, v)
			}
		case "mcp":
			if strings.HasPrefix(trimmed, "- ") {
				val := unquote(strings.TrimPrefix(trimmed, "- "))
				if subSection == "blocked_servers" {
					p.MCP.BlockedServers = append(p.MCP.BlockedServers, val)
				} else if subSection == "allowed_servers" {
					p.MCP.AllowedServers = append(p.MCP.AllowedServers, AllowedMCP{Name: val})
				}
				continue
			}
			k, v := splitKV(trimmed)
			switch k {
			case "require_pinned_packages":
				p.MCP.RequirePinnedPackages = strings.EqualFold(unquote(v), "true")
				subSection = ""
			case "block_toxic_combos":
				p.MCP.BlockToxicCombos = strings.EqualFold(unquote(v), "true")
				subSection = ""
			case "blocked_servers", "allowed_servers", "pinned_hashes":
				subSection = k
			default:
				if subSection == "pinned_hashes" && k != "" && v != "" {
					if p.MCP.PinnedHashes == nil {
						p.MCP.PinnedHashes = make(map[string]string)
					}
					p.MCP.PinnedHashes[unquote(k)] = unquote(v)
				}
			}
		}
	}
	flushDetector()
	return p, nil
}

// RenderYAML renders a Policy into clean, canonical stopbar.yaml.
func RenderYAML(p Policy) string {
	var b strings.Builder
	b.WriteString("version: 1\n")
	if p.PolicyID != "" {
		fmt.Fprintf(&b, "policy_id: %q\n", p.PolicyID)
	}
	if p.OrgName != "" {
		fmt.Fprintf(&b, "org_name: %q\n", p.OrgName)
	}
	mode := p.HookMode
	if mode == "" {
		mode = "enforce"
	}
	fmt.Fprintf(&b, "hook_mode: %s\n\n", mode)

	writeList := func(name string, items []string) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&b, "%s:\n", name)
		for _, it := range items {
			fmt.Fprintf(&b, "  - %q\n", it)
		}
		b.WriteByte('\n')
	}
	writeList("blocked_paths", p.BlockedPaths)
	writeList("allowed_paths", p.AllowedPaths)
	writeList("blocked_commands", p.BlockedCommands)

	if len(p.CustomDetectors) > 0 {
		b.WriteString("custom_detectors:\n")
		for _, d := range p.CustomDetectors {
			fmt.Fprintf(&b, "  - id: %q\n", d.ID)
			fmt.Fprintf(&b, "    name: %q\n", d.Name)
			fmt.Fprintf(&b, "    severity: %s\n", d.Severity)
			fmt.Fprintf(&b, "    pattern: %q\n", d.Pattern)
		}
		b.WriteByte('\n')
	}

	b.WriteString("mcp:\n")
	fmt.Fprintf(&b, "  require_pinned_packages: %t\n", p.MCP.RequirePinnedPackages)
	fmt.Fprintf(&b, "  block_toxic_combos: %t\n", p.MCP.BlockToxicCombos)
	if len(p.MCP.AllowedServers) > 0 {
		b.WriteString("  allowed_servers:\n")
		for _, s := range p.MCP.AllowedServers {
			if strings.TrimSpace(s.Name) != "" {
				fmt.Fprintf(&b, "    - %q\n", s.Name)
			}
		}
	}
	if len(p.MCP.BlockedServers) > 0 {
		b.WriteString("  blocked_servers:\n")
		for _, s := range p.MCP.BlockedServers {
			fmt.Fprintf(&b, "    - %q\n", s)
		}
	}
	if len(p.MCP.PinnedHashes) > 0 {
		b.WriteString("  pinned_hashes:\n")
		for k, v := range p.MCP.PinnedHashes {
			fmt.Fprintf(&b, "    %q: %q\n", k, v)
		}
	}
	return b.String()
}

// SaveFile atomically writes a Policy in YAML format.
func SaveFile(path string, p Policy) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(RenderYAML(p)), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// MatchesBlockedPath returns true if filePath matches BlockedPaths and not AllowedPaths.
func (p Policy) MatchesBlockedPath(filePath string) bool {
	filePath = strings.TrimSpace(filePath)
	if filePath == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(filePath))
	slash := strings.ToLower(filepath.ToSlash(filePath))

	for _, allow := range p.AllowedPaths {
		if matchGlobOrBase(strings.ToLower(allow), base, slash) {
			return false
		}
	}
	if strings.Contains(slash, "/.ssh/") || strings.Contains(slash, "/.aws/credentials") {
		return true
	}
	for _, blk := range p.BlockedPaths {
		lb := strings.ToLower(blk)
		// Avoid blocking frontend localization bundles like `i18n/auth.json` or `locales/en/auth.json`
		// on the generic `auth.json` rule while still blocking root/config `~/.codex/auth.json` and `auth.json`.
		if lb == "auth.json" && isLocalizationAuthPath(slash) {
			continue
		}
		if matchGlobOrBase(lb, base, slash) {
			return true
		}
	}
	return false
}

func isLocalizationAuthPath(slash string) bool {
	padded := "/" + strings.TrimPrefix(slash, "/")
	for _, dir := range []string{"/i18n/", "/locales/", "/locale/", "/translations/", "/lang/", "/messages/"} {
		if strings.Contains(padded, dir) {
			return true
		}
	}
	return false
}

// MatchesBlockedCommand returns the matching pattern if cmd violates BlockedCommands.
func (p Policy) MatchesBlockedCommand(cmd string) (string, bool) {
	for _, pat := range p.BlockedCommands {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		if re.MatchString(cmd) {
			return pat, true
		}
	}
	return "", false
}

func matchGlobOrBase(pat, base, slash string) bool {
	if ok, _ := filepath.Match(pat, base); ok {
		return true
	}
	if ok, _ := filepath.Match(pat, slash); ok {
		return true
	}
	return strings.HasSuffix(slash, "/"+pat)
}

func assignDetectorField(d *CustomDetector, k, v string) {
	switch k {
	case "id":
		d.ID = unquote(v)
	case "name":
		d.Name = unquote(v)
	case "severity":
		d.Severity = strings.ToUpper(unquote(v))
	case "pattern":
		d.Pattern = unquote(v)
	}
}

func splitKV(line string) (string, string) {
	idx := strings.IndexByte(line, ':')
	if idx < 0 {
		return strings.TrimSpace(line), ""
	}
	return strings.TrimSpace(line[:idx]), strings.TrimSpace(line[idx+1:])
}

func unquote(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		if u, err := strconv.Unquote(v); err == nil {
			return u
		}
		return v[1 : len(v)-1]
	}
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return v[1 : len(v)-1]
	}
	return v
}

func appendUnique(dst, src []string) []string {
	seen := make(map[string]bool, len(dst))
	for _, s := range dst {
		seen[s] = true
	}
	for _, s := range src {
		if s != "" && !seen[s] {
			seen[s] = true
			dst = append(dst, s)
		}
	}
	return dst
}
