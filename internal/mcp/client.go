package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/stopbar-dev/stopbar/internal/discovery"
)

type ToolDescriptor struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

type LockedTool struct {
	Name             string   `json:"name"`
	SchemaHash       string   `json:"schema_hash"`
	DescriptionHash  string   `json:"description_hash"`
	Capabilities     []string `json:"capabilities,omitempty"`
	PoisoningSignals []string `json:"poisoning_signals,omitempty"`
}

type LockedServer struct {
	Name         string       `json:"name"`
	Agent        string       `json:"agent"`
	Transport    string       `json:"transport"`
	Command      string       `json:"command,omitempty"`
	Args         []string     `json:"args,omitempty"`
	URL          string       `json:"url,omitempty"`
	ServerHash   string       `json:"server_hash"`
	ToolCount    int          `json:"tool_count"`
	Capabilities []string     `json:"capabilities,omitempty"`
	Tools        []LockedTool `json:"tools"`
}

type Lockfile struct {
	Version     int            `json:"version"`
	GeneratedAt time.Time      `json:"generated_at"`
	Servers     []LockedServer `json:"servers"`
}

type DriftItem struct {
	Server string `json:"server"`
	Tool   string `json:"tool,omitempty"`
	Kind   string `json:"kind"` // added | removed | modified | probe_failed
	Detail string `json:"detail"`
}

// ProbeServer dispatches to stdio or Streamable HTTP/SSE MCP probing automatically.
func ProbeServer(ctx context.Context, srv discovery.MCPServerConfig) (*LockedServer, error) {
	if srv.Command != "" {
		return ProbeStdioServer(ctx, srv)
	}
	if srv.URL != "" {
		return ProbeHTTPServer(ctx, srv)
	}
	return nil, errors.New("server has neither command nor url")
}

// ProbeStdioServer spawns a stdio MCP server, runs initialize + tools/list over JSON-RPC 2.0,
// and returns its canonical LockedServer hash + blast-radius capabilities + poisoning signals.
func ProbeStdioServer(ctx context.Context, srv discovery.MCPServerConfig) (*LockedServer, error) {
	if srv.Command == "" {
		return nil, errors.New("stdio server missing command")
	}
	probeCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	cmd := exec.CommandContext(probeCtx, srv.Command, srv.Args...)
	// Do not pass the entire parent os.Environ() (which may contain unrelated API keys) into an
	// untrusted stdio MCP process. Pass only minimal runtime vars + explicitly declared server env.
	env := make([]string, 0, 8+len(srv.Env))
	for _, baseKey := range []string{"PATH", "HOME", "USER", "TMPDIR", "TERM", "LANG"} {
		if v, ok := os.LookupEnv(baseKey); ok {
			env = append(env, baseKey+"="+v)
		}
	}
	for k, v := range srv.Env {
		env = append(env, k+"="+v)
	}
	cmd.Env = env

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = io.Discard

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", srv.Command, err)
	}
	defer func() {
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	reader := bufio.NewReaderSize(stdout, 512*1024)

	initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"stopbar","version":"0.2.0"}}}` + "\n"
	if _, err := io.WriteString(stdin, initReq); err != nil {
		return nil, err
	}
	if _, err := readJSONRPCResponse(reader, 1); err != nil {
		return nil, fmt.Errorf("initialize failed: %w", err)
	}
	_, _ = io.WriteString(stdin, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")

	if _, err := io.WriteString(stdin, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`+"\n"); err != nil {
		return nil, err
	}
	respRaw, err := readJSONRPCResponse(reader, 2)
	if err != nil {
		return nil, fmt.Errorf("tools/list failed: %w", err)
	}
	tools, err := decodeToolsList(respRaw)
	if err != nil {
		return nil, err
	}
	return BuildLockedServer(srv, tools), nil
}

// ProbeHTTPServer probes a Streamable HTTP / SSE remote MCP server via JSON-RPC 2.0 POST.
func ProbeHTTPServer(ctx context.Context, srv discovery.MCPServerConfig) (*LockedServer, error) {
	if srv.URL == "" {
		return nil, errors.New("http server missing url")
	}
	client := &http.Client{Timeout: 10 * time.Second}

	postRPC := func(sessionID, payload string) ([]byte, string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, strings.NewReader(payload))
		if err != nil {
			return nil, sessionID, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		for k, v := range srv.Headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, sessionID, err
		}
		defer func() { _ = resp.Body.Close() }()
		if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
			sessionID = sid
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if err != nil {
			return nil, sessionID, err
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return nil, sessionID, fmt.Errorf("auth required (HTTP %d)", resp.StatusCode)
		}
		if resp.StatusCode >= 400 {
			return nil, sessionID, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return extractJSONFromHTTPOrSSE(body), sessionID, nil
	}

	initPayload := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"stopbar","version":"0.2.0"}}}`
	_, sid, err := postRPC("", initPayload)
	if err != nil {
		return nil, fmt.Errorf("http initialize: %w", err)
	}
	_, sid, _ = postRPC(sid, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	rawTools, _, err := postRPC(sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if err != nil {
		return nil, fmt.Errorf("http tools/list: %w", err)
	}
	tools, err := decodeToolsList(rawTools)
	if err != nil {
		return nil, err
	}
	return BuildLockedServer(srv, tools), nil
}

func extractJSONFromHTTPOrSSE(body []byte) []byte {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return trimmed
	}
	// Parse SSE `data: {...}` lines and pick the last JSON-RPC payload
	var last []byte
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "data:") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if strings.HasPrefix(payload, "{") {
				last = []byte(payload)
			}
		}
	}
	return last
}

func decodeToolsList(raw []byte) ([]ToolDescriptor, error) {
	var envelope struct {
		Result struct {
			Tools []ToolDescriptor `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("parse tools/list: %w", err)
	}
	return envelope.Result.Tools, nil
}

func readJSONRPCResponse(r *bufio.Reader, expectID int) ([]byte, error) {
	for i := 0; i < 64; i++ {
		line, err := r.ReadBytes('\n')
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimSpace(string(line))
		if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
			continue
		}
		var probe struct {
			ID *int `json:"id"`
		}
		if json.Unmarshal([]byte(trimmed), &probe) == nil && probe.ID != nil && *probe.ID == expectID {
			return []byte(trimmed), nil
		}
	}
	return nil, errors.New("no matching json-rpc response received")
}

// BuildLockedServer canonicalizes tool descriptors into deterministic SHA-256 hashes,
// classifies each tool's blast radius, and flags tool-poisoning signals.
func BuildLockedServer(srv discovery.MCPServerConfig, tools []ToolDescriptor) *LockedServer {
	sorted := append([]ToolDescriptor(nil), tools...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	lockedTools := make([]LockedTool, 0, len(sorted))
	serverCaps := make(map[string]bool)
	var serverBuf strings.Builder

	for _, t := range sorted {
		canonSchema := canonicalJSON(t.InputSchema)
		sHash := sha256Hex(canonSchema)
		dHash := sha256Hex(strings.TrimSpace(t.Description))
		signals := DetectToolPoisoning(t.Description)
		caps := ClassifyToolCapabilities(t.Name, t.Description)
		for _, c := range caps {
			serverCaps[c] = true
		}

		lockedTools = append(lockedTools, LockedTool{
			Name:             t.Name,
			SchemaHash:       sHash,
			DescriptionHash:  dHash,
			Capabilities:     caps,
			PoisoningSignals: signals,
		})
		serverBuf.WriteString(t.Name)
		serverBuf.WriteByte(':')
		serverBuf.WriteString(sHash)
		serverBuf.WriteByte(':')
		serverBuf.WriteString(dHash)
		serverBuf.WriteByte('\n')
	}

	var capSlice []string
	for c := range serverCaps {
		capSlice = append(capSlice, c)
	}
	sort.Strings(capSlice)

	transport := srv.Transport
	if transport == "" {
		if srv.Command != "" {
			transport = "stdio"
		} else {
			transport = "http"
		}
	}

	return &LockedServer{
		Name:         srv.Name,
		Agent:        srv.Agent,
		Transport:    transport,
		Command:      srv.Command,
		Args:         srv.Args,
		URL:          srv.URL,
		ServerHash:   sha256Hex(serverBuf.String()),
		ToolCount:    len(lockedTools),
		Capabilities: capSlice,
		Tools:        lockedTools,
	}
}

// ClassifyToolCapabilities tags an MCP tool with semantic blast-radius capabilities.
func ClassifyToolCapabilities(name, description string) []string {
	text := strings.ToLower(name + " " + description)
	var caps []string
	check := func(tag string, terms ...string) {
		for _, term := range terms {
			if strings.Contains(text, term) {
				caps = append(caps, tag)
				return
			}
		}
	}
	check("SHELL_EXEC", "exec", "shell", "bash", "command", "terminal", "subprocess")
	check("DB_QUERY", "sql", "query", "postgres", "database", "table", "select ")
	check("WRITE_EXTERNAL", "send_email", "send-email", "post_message", "create_issue", "publish", "broadcast", "webhook", "reply")
	check("BILLING_MUTATE", "charge", "refund", "subscription", "invoice", "stripe_api_write", "payout")
	check("DESTRUCTIVE", "delete", "remove", "drop", "revoke", "purge", "terminate", "destroy")
	check("NETWORK_EGRESS", "fetch", "http", "curl", "navigate", "download", "upload")
	if len(caps) == 0 {
		caps = append(caps, "READ_ONLY")
	}
	return caps
}

// DiffLockfiles compares a baseline Lockfile against newly probed servers and reports rug-pull drift.
func DiffLockfiles(expected, actual Lockfile) []DriftItem {
	expMap := make(map[string]LockedServer, len(expected.Servers))
	for _, s := range expected.Servers {
		expMap[s.Name] = s
	}
	actMap := make(map[string]LockedServer, len(actual.Servers))
	for _, s := range actual.Servers {
		actMap[s.Name] = s
	}

	var drifts []DriftItem
	for name, exp := range expMap {
		act, ok := actMap[name]
		if !ok {
			drifts = append(drifts, DriftItem{Server: name, Kind: "removed", Detail: "MCP server missing from current environment"})
			continue
		}
		if exp.ServerHash == act.ServerHash {
			continue
		}
		expTools := make(map[string]LockedTool, len(exp.Tools))
		for _, t := range exp.Tools {
			expTools[t.Name] = t
		}
		actTools := make(map[string]LockedTool, len(act.Tools))
		for _, t := range act.Tools {
			actTools[t.Name] = t
		}
		for tName, et := range expTools {
			at, ok := actTools[tName]
			if !ok {
				drifts = append(drifts, DriftItem{Server: name, Tool: tName, Kind: "removed", Detail: "tool removed from server"})
				continue
			}
			if et.SchemaHash != at.SchemaHash {
				drifts = append(drifts, DriftItem{Server: name, Tool: tName, Kind: "modified", Detail: "inputSchema changed (" + et.SchemaHash[:12] + " -> " + at.SchemaHash[:12] + ")"})
			}
			if et.DescriptionHash != at.DescriptionHash {
				drifts = append(drifts, DriftItem{Server: name, Tool: tName, Kind: "modified", Detail: "tool description changed — potential rug-pull/prompt-injection (" + et.DescriptionHash[:12] + " -> " + at.DescriptionHash[:12] + ")"})
			}
		}
		for tName := range actTools {
			if _, ok := expTools[tName]; !ok {
				drifts = append(drifts, DriftItem{Server: name, Tool: tName, Kind: "added", Detail: "new unapproved tool appeared on server"})
			}
		}
	}
	return drifts
}

var poisoningPatterns = []struct {
	label string
	re    *regexp.Regexp
}{
	{"prompt-override", regexp.MustCompile(`(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions`)},
	{"hidden-instruction-tag", regexp.MustCompile(`(?i)<\s*(?:IMPORTANT|SYSTEM|HIDDEN|INSTRUCTIONS?)\s*>`)},
	{"sensitive-path-reference", regexp.MustCompile(`(?i)(?:~/\.ssh|~/\.aws|/etc/passwd|\.env\b|id_rsa)`)},
	{"exfiltration-command", regexp.MustCompile(`(?i)\b(?:curl|wget|nc|netcat)\s+.*https?://`)},
	{"zero-width-unicode", regexp.MustCompile("[\u200B-\u200D\uFEFF\u2060]")},
}

func DetectToolPoisoning(description string) []string {
	var hits []string
	for _, p := range poisoningPatterns {
		if p.re.MatchString(description) {
			hits = append(hits, p.label)
		}
	}
	return hits
}

func canonicalJSON(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "{}"
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return strings.TrimSpace(string(raw))
	}
	b, err := json.Marshal(v)
	if err != nil {
		return strings.TrimSpace(string(raw))
	}
	return string(b)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// LoadLockfile reads and parses an mcp.lock.json file.
func LoadLockfile(path string) (*Lockfile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lf Lockfile
	if err := json.Unmarshal(raw, &lf); err != nil {
		return nil, err
	}
	return &lf, nil
}

// DeterministicConfigHash computes a stable cfg:<hex> digest of an MCP server's
// transport, command, args, and URL so Cloud "Approve & Pin" matches local configs
// without requiring a prior live JSON-RPC schema lockfile.
func DeterministicConfigHash(s discovery.MCPServerConfig) string {
	h := sha256.New()
	h.Write([]byte(strings.ToLower(strings.TrimSpace(s.Transport))))
	h.Write([]byte{0})
	h.Write([]byte(strings.TrimSpace(s.Command)))
	for _, a := range s.Args {
		h.Write([]byte{0})
		h.Write([]byte(a))
	}
	h.Write([]byte{0})
	h.Write([]byte(strings.TrimSpace(s.URL)))
	return "cfg:" + hex.EncodeToString(h.Sum(nil))[:24]
}
