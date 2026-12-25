package cloudclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/stopbar-dev/stopbar/internal/policy"
)

type Credentials struct {
	APIURL      string    `json:"api_url"`
	MachineID   string    `json:"machine_id"`
	MachineKey  string    `json:"machine_key"`
	OrgID       string    `json:"org_id"`
	OrgName     string    `json:"org_name"`
	EnrolledAt  time.Time `json:"enrolled_at"`
}

// CheckInPayload is strictly zero-knowledge: it carries ONLY fingerprints, masked prefixes,
// verification status, leak vectors, and MCP schema hashes — NEVER raw secrets or transcripts.
type CheckInPayload struct {
	MachineID   string              `json:"machine_id"`
	Hostname    string              `json:"hostname"`
	OS          string              `json:"os"`
	Arch        string              `json:"arch"`
	CLIVersion  string              `json:"cli_version"`
	PolicyID    string              `json:"policy_id"`
	Hooks       map[string]bool     `json:"hooks"` // claude_code, cursor, codex
	FilesScanned int                `json:"files_scanned"`
	Findings     []IncidentSummary  `json:"findings"`
	MCPServers   []MCPServerSummary `json:"mcp_servers"`
	MCPRisks     []MCPRiskSummary   `json:"mcp_risks"`
	HookEvents   []HookEventSummary `json:"hook_events,omitempty"`
	CheckedInAt  time.Time          `json:"checked_in_at"`
}

type HookEventSummary struct {
	Timestamp     time.Time `json:"timestamp"`
	Action        string    `json:"action"`         // blocked | audited
	Tool          string    `json:"tool"`
	RuleKind      string    `json:"rule_kind"`
	TargetSummary string    `json:"target_summary"`
}

type IncidentSummary struct {
	Fingerprint    string   `json:"fingerprint"`
	RuleID         string   `json:"rule_id"`
	RuleName       string   `json:"rule_name"`
	Severity       string   `json:"severity"`
	Masked         string   `json:"masked"`
	VerifiedStatus string   `json:"verified_status"` // ACTIVE | REVOKED | UNVERIFIED
	Vectors        []string `json:"vectors"`
	Agents         []string `json:"agents"`
	Projects       []string `json:"projects,omitempty"`
	Occurrences    int      `json:"occurrences"`
	FileCount      int      `json:"file_count"`
}

type MCPServerSummary struct {
	Name         string   `json:"name"`
	Agent        string   `json:"agent"`
	Transport    string   `json:"transport"`
	Pinned       bool     `json:"pinned"`
	ToolCount    int      `json:"tool_count"`
	ServerHash   string   `json:"server_hash,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

type MCPRiskSummary struct {
	ServerName string `json:"server_name"`
	Agent      string `json:"agent"`
	RiskID     string `json:"risk_id"`
	Severity   string `json:"severity"`
	Message    string `json:"message"`
}

type Client struct {
	http *http.Client
}

func New() *Client {
	return &Client{http: &http.Client{Timeout: 15 * time.Second}}
}

func DefaultCredentialsPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "stopbar", "credentials.json")
}

func LoadCredentials(path string) (*Credentials, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Credentials
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	if c.APIURL == "" || c.MachineKey == "" {
		return nil, errors.New("incomplete stopbar credentials")
	}
	return &c, nil
}

func SaveCredentials(path string, c Credentials) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Enroll exchanges an org enrollment token for a machine-scoped API credential.
func (c *Client) Enroll(ctx context.Context, apiURL, enrollToken, cliVersion string) (*Credentials, error) {
	apiURL = strings.TrimRight(strings.TrimSpace(apiURL), "/")
	if apiURL == "" || strings.TrimSpace(enrollToken) == "" {
		return nil, errors.New("api_url and enroll_token are required")
	}
	host, _ := os.Hostname()
	body, _ := json.Marshal(map[string]string{
		"enroll_token": strings.TrimSpace(enrollToken),
		"hostname":     host,
		"os":           runtime.GOOS,
		"arch":         runtime.GOARCH,
		"cli_version":  cliVersion,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL+"/api/v1/agent/enroll", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("enroll failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		MachineID  string `json:"machine_id"`
		MachineKey string `json:"machine_key"`
		OrgID      string `json:"org_id"`
		OrgName    string `json:"org_name"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("parse enroll response: %w", err)
	}
	return &Credentials{
		APIURL:     apiURL,
		MachineID:  out.MachineID,
		MachineKey: out.MachineKey,
		OrgID:      out.OrgID,
		OrgName:    out.OrgName,
		EnrolledAt: time.Now().UTC(),
	}, nil
}

// FetchPolicy pulls the latest org policy bundle from the Control Plane.
func (c *Client) FetchPolicy(ctx context.Context, creds *Credentials) (*policy.Policy, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(creds.APIURL, "/")+"/api/v1/agent/policy", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+creds.MachineKey)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("fetch policy failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var pol policy.Policy
	if err := json.Unmarshal(raw, &pol); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	return &pol, nil
}

// PushCheckIn uploads the zero-knowledge posture & incident metadata report.
func (c *Client) PushCheckIn(ctx context.Context, creds *Credentials, payload CheckInPayload) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(creds.APIURL, "/")+"/api/v1/agent/checkin", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+creds.MachineKey)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		return fmt.Errorf("check-in failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}
