package agentctx

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
)

type LineContext struct {
	Vector    string `json:"vector"`    // user_prompt | tool_read_file | shell_output | mcp_response | assistant_output | unknown
	Project   string `json:"project"`   // e.g. my-app, billing-api
	Timestamp string `json:"timestamp"` // RFC3339 or date prefix if present
}

// ClassifyLine parses a single matched JSONL record (only invoked on lines with a secret hit)
// to attribute the leak vector, project, and timestamp across Claude Code, Codex, and Antigravity.
func ClassifyLine(agent, filePath string, line []byte) LineContext {
	ctx := LineContext{
		Vector:  "unknown",
		Project: inferProjectFromPath(filePath),
	}
	base := strings.ToLower(filepath.Base(filePath))
	if base == "history.jsonl" {
		ctx.Vector = "user_prompt"
	}

	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ctx
	}

	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return ctx
	}

	// Extract timestamp
	for _, tk := range []string{"timestamp", "ts", "created_at", "createdAt", "time"} {
		if s, ok := obj[tk].(string); ok && len(s) >= 10 {
			ctx.Timestamp = s[:min(19, len(s))]
			break
		}
	}

	// Extract project / cwd if present
	for _, pk := range []string{"project", "cwd", "workspace"} {
		if s, ok := obj[pk].(string); ok && strings.TrimSpace(s) != "" {
			ctx.Project = filepath.Base(strings.TrimRight(s, "/"))
			break
		}
	}

	// Classify leak vector from Claude Code / Codex / Antigravity schema
	recType := strings.ToLower(strVal(obj["type"]))
	role := strings.ToLower(strVal(obj["role"]))
	if msg, ok := obj["message"].(map[string]any); ok {
		if r := strings.ToLower(strVal(msg["role"])); r != "" {
			role = r
		}
		if content, ok := msg["content"].([]any); ok {
			for _, item := range content {
				cm, ok := item.(map[string]any)
				if !ok {
					continue
				}
				ct := strings.ToLower(strVal(cm["type"]))
				if ct == "tool_result" {
					ctx.Vector = classifyToolPayload(line)
					return ctx
				}
				if ct == "tool_use" {
					name := strings.ToLower(strVal(cm["name"]))
					if strings.HasPrefix(name, "mcp__") {
						ctx.Vector = "mcp_response"
						return ctx
					}
					if name == "bash" || name == "run_command" || name == "shell" {
						ctx.Vector = "shell_output"
						return ctx
					}
					if name == "read" || name == "read_file" {
						ctx.Vector = "tool_read_file"
						return ctx
					}
				}
			}
		}
	}

	// Antigravity / Codex / generic hints
	if bytes.Contains(line, []byte(`"tool_result"`)) || bytes.Contains(line, []byte(`"function_call_output"`)) || bytes.Contains(line, []byte(`"tool_response"`)) {
		ctx.Vector = classifyToolPayload(line)
		return ctx
	}
	if bytes.Contains(line, []byte(`"mcp_`)) || bytes.Contains(line, []byte(`"call_mcp_tool"`)) {
		ctx.Vector = "mcp_response"
		return ctx
	}
	if recType == "user" || role == "user" || obj["display"] != nil {
		ctx.Vector = "user_prompt"
		return ctx
	}
	if recType == "assistant" || role == "assistant" {
		ctx.Vector = "assistant_output"
		return ctx
	}
	return ctx
}

func classifyToolPayload(line []byte) string {
	lower := bytes.ToLower(line)
	if bytes.Contains(lower, []byte("mcp__")) || bytes.Contains(lower, []byte("call_mcp_tool")) {
		return "mcp_response"
	}
	if bytes.Contains(lower, []byte(".env")) || bytes.Contains(lower, []byte("read_file")) || bytes.Contains(lower, []byte(`"read"`)) {
		return "tool_read_file"
	}
	if bytes.Contains(lower, []byte("doppler")) || bytes.Contains(lower, []byte("kubectl")) ||
		bytes.Contains(lower, []byte("run_command")) || bytes.Contains(lower, []byte("bash")) ||
		bytes.Contains(lower, []byte("exit code")) || bytes.Contains(lower, []byte("stdout")) {
		return "shell_output"
	}
	return "tool_output"
}

func inferProjectFromPath(p string) string {
	slash := filepath.ToSlash(p)
	// Claude projects encode /Users/foo/Projects/bar as -Users-foo-Projects-bar
	if idx := strings.Index(slash, "/projects/"); idx >= 0 {
		rest := slash[idx+len("/projects/"):]
		seg := strings.SplitN(rest, "/", 2)[0]
		if pIdx := strings.LastIndex(seg, "-Projects-"); pIdx >= 0 {
			return seg[pIdx+len("-Projects-"):]
		}
		if seg != "" {
			return seg
		}
	}
	return ""
}

func strVal(v any) string {
	s, _ := v.(string)
	return s
}
