package discovery

import (
	"bufio"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type TranscriptTarget struct {
	Agent string
	Path  string
	Size  int64
}

type MCPServerConfig struct {
	SourceFile string            `json:"source_file"`
	Agent      string            `json:"agent"`
	Name       string            `json:"name"`
	Transport  string            `json:"transport"` // stdio | http | sse
	Command    string            `json:"command,omitempty"`
	Args       []string          `json:"args,omitempty"`
	URL        string            `json:"url,omitempty"`
	Env        map[string]string `json:"-"` // never serialize raw env values
	EnvKeys    []string          `json:"env_keys,omitempty"`
	Headers    map[string]string `json:"-"` // never serialize raw header values
	HeaderKeys []string          `json:"header_keys,omitempty"`
	Disabled   bool              `json:"disabled,omitempty"`
}

// DiscoverTranscripts finds local coding-agent transcript & session history files
// across Claude Code, Codex, Gemini/Antigravity, Cursor, and Windsurf.
func DiscoverTranscripts(home string) []TranscriptTarget {
	var out []TranscriptTarget
	seen := make(map[string]bool)

	addFile := func(agent, path string) {
		if seen[path] {
			return
		}
		info, err := os.Stat(path)
		if err != nil || info.IsDir() || info.Size() == 0 {
			return
		}
		seen[path] = true
		out = append(out, TranscriptTarget{Agent: agent, Path: path, Size: info.Size()})
	}

	walkExt := func(agent, root string, exts ...string) {
		if _, err := os.Stat(root); err != nil {
			return
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				name := d.Name()
				if name == "node_modules" || name == ".git" || name == "Cache" || name == "Code Cache" {
					return filepath.SkipDir
				}
				return nil
			}
			lower := strings.ToLower(d.Name())
			for _, ext := range exts {
				if strings.HasSuffix(lower, ext) {
					addFile(agent, path)
					break
				}
			}
			return nil
		})
	}

	// Claude Code (transcripts + saved "Don't ask again" approval files)
	addFile("claude-code", filepath.Join(home, ".claude", "history.jsonl"))
	addFile("claude-code", filepath.Join(home, ".claude", "settings.local.json"))
	addFile("claude-code", filepath.Join(home, ".claude", "settings.json"))
	walkExt("claude-code", filepath.Join(home, ".claude", "projects"), ".jsonl")
	walkExt("claude-code", filepath.Join(home, ".claude", "paste-cache"), ".txt", ".json", ".jsonl")

	// OpenAI Codex
	addFile("codex", filepath.Join(home, ".codex", "history.jsonl"))
	walkExt("codex", filepath.Join(home, ".codex", "sessions"), ".jsonl")

	// Antigravity / Gemini
	walkExt("antigravity", filepath.Join(home, ".gemini", "antigravity", "brain"), "transcript.jsonl", "transcript_full.jsonl")
	walkExt("gemini-cli", filepath.Join(home, ".gemini", "tmp"), ".json", ".jsonl")

	// Cursor
	walkExt("cursor", filepath.Join(home, ".cursor", "projects"), ".jsonl", ".json")

	return out
}

// DiscoverScrubTargets returns ONLY transcript, history, and paste-cache files safe for
// in-place automated redaction — deliberately excluding live settings files like
// ~/.claude/settings.json and ~/.claude/settings.local.json so `stopbar scrub --all`
// never mutates active harness configuration.
func DiscoverScrubTargets(home string) []TranscriptTarget {
	all := DiscoverTranscripts(home)
	out := make([]TranscriptTarget, 0, len(all))
	for _, t := range all {
		base := strings.ToLower(filepath.Base(t.Path))
		if base == "settings.json" || base == "settings.local.json" {
			continue
		}
		out = append(out, t)
	}
	return out
}

// DiscoverProjectAgentFiles finds repo-local agent approval/config files that frequently
// retain plaintext credentials (e.g. .claude/settings.local.json).
func DiscoverProjectAgentFiles(projectDir string) []TranscriptTarget {
	if strings.TrimSpace(projectDir) == "" {
		return nil
	}
	candidates := []struct {
		agent string
		path  string
	}{
		{"claude-code", filepath.Join(projectDir, ".claude", "settings.local.json")},
		{"claude-code", filepath.Join(projectDir, ".claude", "settings.json")},
	}
	var out []TranscriptTarget
	for _, c := range candidates {
		info, err := os.Stat(c.path)
		if err != nil || info.IsDir() || info.Size() == 0 {
			continue
		}
		out = append(out, TranscriptTarget{Agent: c.agent, Path: c.path, Size: info.Size()})
	}
	return out
}

// DiscoverMCPConfigs parses real MCP server configurations across user home and optional projectDir.
func DiscoverMCPConfigs(home, projectDir string) []MCPServerConfig {
	var out []MCPServerConfig

	jsonCandidates := []struct {
		agent string
		path  string
	}{
		{"claude-code", filepath.Join(home, ".claude.json")},
		{"claude-desktop", filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")},
		{"claude-desktop", filepath.Join(home, ".config", "Claude", "claude_desktop_config.json")},
		{"gemini-antigravity", filepath.Join(home, ".gemini", "config", "mcp_config.json")},
		{"gemini-antigravity", filepath.Join(home, ".gemini", "antigravity", "mcp_config.json")},
		{"gemini-cli", filepath.Join(home, ".gemini", "settings.json")},
		{"cursor", filepath.Join(home, ".cursor", "mcp.json")},
		{"windsurf", filepath.Join(home, ".codeium", "windsurf", "mcp_config.json")},
	}
	if projectDir != "" {
		jsonCandidates = append(jsonCandidates,
			struct{ agent, path string }{"repo-mcp", filepath.Join(projectDir, ".mcp.json")},
			struct{ agent, path string }{"cursor-repo", filepath.Join(projectDir, ".cursor", "mcp.json")},
		)
	}

	for _, c := range jsonCandidates {
		out = append(out, parseJSONMCPConfig(c.agent, c.path)...)
	}

	// OpenAI Codex TOML config
	out = append(out, parseCodexTOMLMCPConfig(filepath.Join(home, ".codex", "config.toml"))...)
	return out
}

func parseJSONMCPConfig(agent, path string) []MCPServerConfig {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil
	}
	var out []MCPServerConfig
	if m, ok := root["mcpServers"].(map[string]any); ok {
		out = append(out, extractMCPMap(agent, path, m)...)
	}
	// Claude Code also stores per-project mcpServers under projects.<dir>.mcpServers
	if projects, ok := root["projects"].(map[string]any); ok {
		for projPath, pv := range projects {
			pm, ok := pv.(map[string]any)
			if !ok {
				continue
			}
			if m, ok := pm["mcpServers"].(map[string]any); ok {
				out = append(out, extractMCPMap(agent+" ("+filepath.Base(projPath)+")", path, m)...)
			}
		}
	}
	return out
}

func extractMCPMap(agent, path string, m map[string]any) []MCPServerConfig {
	var out []MCPServerConfig
	for name, v := range m {
		obj, ok := v.(map[string]any)
		if !ok {
			continue
		}
		cfg := MCPServerConfig{
			SourceFile: path,
			Agent:      agent,
			Name:       name,
			Env:        make(map[string]string),
			Headers:    make(map[string]string),
		}
		if cmd, ok := obj["command"].(string); ok {
			cfg.Command = cmd
			cfg.Transport = "stdio"
		}
		if args, ok := obj["args"].([]any); ok {
			for _, a := range args {
				if s, ok := a.(string); ok {
					cfg.Args = append(cfg.Args, s)
				}
			}
		}
		for _, urlKey := range []string{"url", "serverUrl", "httpUrl"} {
			if u, ok := obj[urlKey].(string); ok && strings.TrimSpace(u) != "" {
				cfg.URL = strings.TrimSpace(u)
				if cfg.Transport == "" {
					cfg.Transport = "http"
				}
			}
		}
		if t, ok := obj["type"].(string); ok && t != "" {
			cfg.Transport = t
		}
		if d, ok := obj["disabled"].(bool); ok {
			cfg.Disabled = d
		}
		if envMap, ok := obj["env"].(map[string]any); ok {
			for k, ev := range envMap {
				if s, ok := ev.(string); ok {
					cfg.Env[k] = s
					cfg.EnvKeys = append(cfg.EnvKeys, k)
				}
			}
		}
		if hdrMap, ok := obj["headers"].(map[string]any); ok {
			for k, hv := range hdrMap {
				if s, ok := hv.(string); ok {
					cfg.Headers[k] = s
					cfg.HeaderKeys = append(cfg.HeaderKeys, k)
				}
			}
		}
		if cfg.Command != "" || cfg.URL != "" {
			out = append(out, cfg)
		}
	}
	return out
}

// parseCodexTOMLMCPConfig parses [mcp_servers.<name>] tables from Codex's config.toml
// using zero external dependencies.
func parseCodexTOMLMCPConfig(path string) []MCPServerConfig {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	servers := make(map[string]*MCPServerConfig)
	var order []string
	var curName string
	var curSub string // "" | "env" | "http_headers"

	ensure := func(name string) *MCPServerConfig {
		if s, ok := servers[name]; ok {
			return s
		}
		s := &MCPServerConfig{
			SourceFile: path,
			Agent:      "codex",
			Name:       name,
			Env:        make(map[string]string),
			Headers:    make(map[string]string),
		}
		servers[name] = s
		order = append(order, name)
		return s
	}

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.TrimSpace(line[1 : len(line)-1])
			curName, curSub = "", ""
			if strings.HasPrefix(sec, "mcp_servers.") {
				rest := strings.TrimPrefix(sec, "mcp_servers.")
				parts := splitTOMLKey(rest)
				if len(parts) >= 1 {
					curName = parts[0]
					ensure(curName)
					if len(parts) >= 2 {
						curSub = parts[1]
					}
				}
			}
			continue
		}
		if curName == "" {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.Trim(strings.TrimSpace(line[:eq]), `"'`)
		val := strings.TrimSpace(stripTOMLComment(line[eq+1:]))
		srv := ensure(curName)

		switch curSub {
		case "env":
			s := unquoteTOML(val)
			srv.Env[key] = s
			srv.EnvKeys = append(srv.EnvKeys, key)
		case "http_headers", "headers":
			s := unquoteTOML(val)
			srv.Headers[key] = s
			srv.HeaderKeys = append(srv.HeaderKeys, key)
		case "":
			switch key {
			case "command":
				srv.Command = unquoteTOML(val)
				srv.Transport = "stdio"
			case "url":
				srv.URL = unquoteTOML(val)
				if srv.Transport == "" {
					srv.Transport = "http"
				}
			case "args":
				srv.Args = parseTOMLStringArray(val)
			case "enabled":
				if val == "false" {
					srv.Disabled = true
				}
			}
		}
	}

	var out []MCPServerConfig
	for _, name := range order {
		s := servers[name]
		if s.Command != "" || s.URL != "" {
			out = append(out, *s)
		}
	}
	return out
}

func splitTOMLKey(s string) []string {
	var parts []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if c == '.' && !inQuote {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}

func stripTOMLComment(v string) string {
	inQuote := false
	var q byte
	for i := 0; i < len(v); i++ {
		c := v[i]
		if inQuote {
			if c == '\\' && i+1 < len(v) {
				i++
				continue
			}
			if c == q {
				inQuote = false
			}
		} else {
			if c == '"' || c == '\'' {
				inQuote = true
				q = c
			} else if c == '#' {
				return v[:i]
			}
		}
	}
	return v
}

func unquoteTOML(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		return v[1 : len(v)-1]
	}
	return v
}

func parseTOMLStringArray(v string) []string {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "[") || !strings.HasSuffix(v, "]") {
		return nil
	}
	inner := v[1 : len(v)-1]
	var out []string
	var cur strings.Builder
	inQuote := false
	var q byte
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if !inQuote {
			if c == '"' || c == '\'' {
				inQuote = true
				q = c
				cur.Reset()
			}
			continue
		}
		if c == '\\' && q == '"' && i+1 < len(inner) {
			i++
			cur.WriteByte(inner[i])
			continue
		}
		if c == q {
			inQuote = false
			out = append(out, cur.String())
			continue
		}
		cur.WriteByte(c)
	}
	return out
}
