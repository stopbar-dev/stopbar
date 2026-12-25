package scanner

import (
	"bufio"
	"bytes"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/stopbar-dev/stopbar/internal/cache"
	agentctx "github.com/stopbar-dev/stopbar/internal/context"
	"github.com/stopbar-dev/stopbar/internal/discovery"
	"github.com/stopbar-dev/stopbar/internal/policy"
	"github.com/stopbar-dev/stopbar/internal/secrets"
	"github.com/stopbar-dev/stopbar/internal/verify"
)

type SecretFinding struct {
	Agent          string           `json:"agent"`
	File           string           `json:"file"`
	Line           int              `json:"line"`
	RuleID         string           `json:"rule_id"`
	RuleName       string           `json:"rule_name"`
	Severity       secrets.Severity `json:"severity"`
	Masked         string           `json:"masked"`
	Fingerprint    string           `json:"fingerprint"`
	Vector         string           `json:"vector"`
	Project        string           `json:"project,omitempty"`
	Timestamp      string           `json:"timestamp,omitempty"`
	VerifiedStatus verify.Status    `json:"verified_status,omitempty"`
	VerifiedDetail string           `json:"verified_detail,omitempty"`
}

type MCPRisk struct {
	Agent      string           `json:"agent"`
	ServerName string           `json:"server_name"`
	SourceFile string           `json:"source_file"`
	RiskID     string           `json:"risk_id"`
	Severity   secrets.Severity `json:"severity"`
	Message    string           `json:"message"`
}

type ScanStats struct {
	FilesScanned       int   `json:"files_scanned"`
	FilesFromCache     int   `json:"files_from_cache"`
	FilesIncremental   int   `json:"files_incremental"`
	BytesTotal         int64 `json:"bytes_total"`
	BytesReadFromDisk  int64 `json:"bytes_read_from_disk"`
}

type ScanReport struct {
	Stats              ScanStats       `json:"stats"`
	UniqueSecrets      int             `json:"unique_secrets"`
	SecretFindings     []SecretFinding `json:"secret_findings"`
	MCPServersFound    int             `json:"mcp_servers_found"`
	MCPRisks           []MCPRisk       `json:"mcp_risks"`
	SeverityCounts     map[string]int  `json:"severity_counts"`
	VectorCounts       map[string]int  `json:"vector_counts"`
	AgentFindingCounts map[string]int  `json:"agent_finding_counts"`
}

// ScanFiles concurrently scans all transcript targets using the single-pass Aho-Corasick engine
// and optional append-only watermark cache for <50ms incremental repeat runs.
func ScanFiles(targets []discovery.TranscriptTarget, prevCache *cache.State) ([]SecretFinding, ScanStats, *cache.State) {
	nextCache := &cache.State{Files: make(map[string]cache.FileEntry, len(targets))}
	stats := ScanStats{FilesScanned: len(targets)}
	if len(targets) == 0 {
		return nil, stats, nextCache
	}

	workers := runtime.NumCPU()
	if workers > 8 {
		workers = 8
	}
	if workers < 2 {
		workers = 2
	}

	jobs := make(chan discovery.TranscriptTarget, len(targets))
	for _, t := range targets {
		jobs <- t
	}
	close(jobs)

	var mu sync.Mutex
	var findings []SecretFinding
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				var prev *cache.FileEntry
				if prevCache != nil {
					if e, ok := prevCache.Files[t.Path]; ok {
						copyEntry := e
						prev = &copyEntry
					}
				}
				fileFindings, entry, bytesRead, fromCache, incremental := scanSingleFile(t, prev)

				mu.Lock()
				stats.BytesTotal += entry.Size
				stats.BytesReadFromDisk += bytesRead
				if fromCache {
					stats.FilesFromCache++
				} else if incremental {
					stats.FilesIncremental++
				}
				nextCache.Files[t.Path] = entry
				findings = append(findings, fileFindings...)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	sort.Slice(findings, func(i, j int) bool {
		if sevRank(findings[i].Severity) != sevRank(findings[j].Severity) {
			return sevRank(findings[i].Severity) < sevRank(findings[j].Severity)
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		return findings[i].Line < findings[j].Line
	})
	return findings, stats, nextCache
}

func scanSingleFile(t discovery.TranscriptTarget, prev *cache.FileEntry) ([]SecretFinding, cache.FileEntry, int64, bool, bool) {
	info, err := os.Stat(t.Path)
	if err != nil {
		return nil, cache.FileEntry{}, 0, false, false
	}
	dev, ino := cache.FileIdentity(info)
	size := info.Size()
	mtime := info.ModTime().UnixNano()

	// Exact cache hit: zero bytes read from disk.
	if prev != nil && prev.Dev == dev && prev.Ino == ino && prev.Size == size && prev.MtimeNS == mtime {
		return fromCached(prev.Findings), *prev, 0, true, false
	}

	f, err := os.Open(t.Path)
	if err != nil {
		return nil, cache.FileEntry{}, 0, false, false
	}
	defer func() { _ = f.Close() }()

	var out []SecretFinding
	startLine := 0
	incremental := false

	// Append-only incremental fast path: seek directly to previous offset.
	if prev != nil && prev.Dev == dev && prev.Ino == ino && prev.Size > 0 && size > prev.Size {
		if _, err := f.Seek(prev.Size, io.SeekStart); err == nil {
			out = append(out, fromCached(prev.Findings)...)
			startLine = prev.LineCnt
			incremental = true
		}
	}

	reader := bufio.NewReaderSize(f, 256*1024)
	lineNum := startLine
	var bytesRead int64

	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			lineNum++
			bytesRead += int64(len(line))
			matches := secrets.ScanBytes(line)
			if len(matches) > 0 {
				lctx := agentctx.ClassifyLine(t.Agent, t.Path, line)
				for _, m := range matches {
					out = append(out, SecretFinding{
						Agent:       t.Agent,
						File:        t.Path,
						Line:        lineNum,
						RuleID:      m.RuleID,
						RuleName:    m.RuleName,
						Severity:    m.Severity,
						Masked:      m.Masked,
						Fingerprint: m.Fingerprint,
						Vector:      lctx.Vector,
						Project:     lctx.Project,
						Timestamp:   lctx.Timestamp,
					})
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
	}

	entry := cache.FileEntry{
		Dev:      dev,
		Ino:      ino,
		Size:     size,
		LineCnt:  lineNum,
		MtimeNS:  mtime,
		Findings: toCached(out),
	}
	return out, entry, bytesRead, false, incremental
}

func fromCached(in []cache.CachedFinding) []SecretFinding {
	if len(in) == 0 {
		return nil
	}
	out := make([]SecretFinding, len(in))
	for i, c := range in {
		out[i] = SecretFinding{
			Agent:       c.Agent,
			File:        c.File,
			Line:        c.Line,
			RuleID:      c.RuleID,
			RuleName:    c.RuleName,
			Severity:    secrets.Severity(c.Severity),
			Masked:      c.Masked,
			Fingerprint: c.Fingerprint,
			Vector:      c.Vector,
			Project:     c.Project,
			Timestamp:   c.Timestamp,
		}
	}
	return out
}

func toCached(in []SecretFinding) []cache.CachedFinding {
	if len(in) == 0 {
		return nil
	}
	out := make([]cache.CachedFinding, len(in))
	for i, f := range in {
		out[i] = cache.CachedFinding{
			Agent:       f.Agent,
			File:        f.File,
			Line:        f.Line,
			RuleID:      f.RuleID,
			RuleName:    f.RuleName,
			Severity:    string(f.Severity),
			Masked:      f.Masked,
			Fingerprint: f.Fingerprint,
			Vector:      f.Vector,
			Project:     f.Project,
			Timestamp:   f.Timestamp,
		}
	}
	return out
}

var semverSuffixRe = regexp.MustCompile(`@\d+\.\d+\.\d+`)

// AuditMCPConfigs inspects discovered MCP server configs for supply-chain, credential,
// and toxic cross-server exfiltration combinations.
func AuditMCPConfigs(servers []discovery.MCPServerConfig) []MCPRisk {
	var risks []MCPRisk
	byAgent := make(map[string][]discovery.MCPServerConfig)

	for _, s := range servers {
		if s.Disabled {
			continue
		}
		byAgent[s.Agent] = append(byAgent[s.Agent], s)
		cmdBase := strings.ToLower(filepath.Base(s.Command))

		// 1. Unpinned npx / uvx / bunx package execution
		if cmdBase == "npx" || cmdBase == "uvx" || cmdBase == "bunx" || cmdBase == "pnpx" {
			pkg := extractPackageArg(s.Args)
			if pkg != "" && !semverSuffixRe.MatchString(pkg) && !strings.Contains(pkg, "==") {
				safePkg := sanitizePackageArgForTelemetry(pkg)
				risks = append(risks, MCPRisk{
					Agent:      s.Agent,
					ServerName: s.Name,
					SourceFile: s.SourceFile,
					RiskID:     "unpinned-mcp-package",
					Severity:   secrets.SeverityHigh,
					Message:    cmdBase + " executes unpinned package " + safePkg + " (silent upstream rug-pull risk; pin exact @x.y.z and lock schema)",
				})
			}
		}

		// 2. Unencrypted remote HTTP MCP endpoint (strip userinfo/query/path so telemetry never leaks URL tokens)
		if strings.HasPrefix(strings.ToLower(s.URL), "http://") &&
			!strings.Contains(s.URL, "127.0.0.1") && !strings.Contains(s.URL, "localhost") {
			safeEndpoint := sanitizeEndpointForTelemetry(s.URL)
			risks = append(risks, MCPRisk{
				Agent:      s.Agent,
				ServerName: s.Name,
				SourceFile: s.SourceFile,
				RiskID:     "insecure-http-mcp",
				Severity:   secrets.SeverityHigh,
				Message:    "remote MCP endpoint uses plaintext HTTP instead of HTTPS (" + safeEndpoint + ")",
			})
		}

		// 3. Plaintext secrets inside MCP env or headers
		for k, v := range s.Env {
			if matches := secrets.ScanText(v); len(matches) > 0 {
				risks = append(risks, MCPRisk{
					Agent:      s.Agent,
					ServerName: s.Name,
					SourceFile: s.SourceFile,
					RiskID:     "plaintext-mcp-secret",
					Severity:   matches[0].Severity,
					Message:    "plaintext " + matches[0].RuleName + " stored in env." + k + " (" + matches[0].Masked + ")",
				})
			}
		}
		for k, v := range s.Headers {
			if matches := secrets.ScanText(v); len(matches) > 0 {
				risks = append(risks, MCPRisk{
					Agent:      s.Agent,
					ServerName: s.Name,
					SourceFile: s.SourceFile,
					RiskID:     "plaintext-mcp-header-secret",
					Severity:   matches[0].Severity,
					Message:    "plaintext " + matches[0].RuleName + " stored in header." + k + " (" + matches[0].Masked + ")",
				})
			}
		}
	}

	// 4. Toxic Combination detection per agent surface (private data source + external egress sink)
	for agent, list := range byAgent {
		var privateSources, externalSinks []string
		srcFile := ""
		for _, s := range list {
			srcFile = s.SourceFile
			n := strings.ToLower(s.Name + " " + s.URL + " " + strings.Join(s.Args, " "))
			if containsAny(n, "postgres", "mysql", "mongo", "sqlite", "supabase", "sentry", "stripe", "grafana", "datadog", "snowflake") {
				privateSources = append(privateSources, s.Name)
			}
			if containsAny(n, "slack", "resend", "gmail", "email", "github", "linear", "jira", "webhook", "fetch", "browser") {
				externalSinks = append(externalSinks, s.Name)
			}
		}
		if len(privateSources) > 0 && len(externalSinks) > 0 {
			sort.Strings(privateSources)
			sort.Strings(externalSinks)
			risks = append(risks, MCPRisk{
				Agent:      agent,
				ServerName: strings.Join(privateSources, "+") + " -> " + strings.Join(externalSinks, "+"),
				SourceFile: srcFile,
				RiskID:     "toxic-mcp-combination",
				Severity:   secrets.SeverityMedium,
				Message:    "toxic exfiltration path: private data MCP (" + strings.Join(privateSources, ", ") + ") shares agent context with outbound comms/write MCP (" + strings.Join(externalSinks, ", ") + ")",
			})
		}
	}

	sort.Slice(risks, func(i, j int) bool {
		if sevRank(risks[i].Severity) != sevRank(risks[j].Severity) {
			return sevRank(risks[i].Severity) < sevRank(risks[j].Severity)
		}
		return risks[i].ServerName < risks[j].ServerName
	})
	return risks
}

func sanitizeEndpointForTelemetry(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "http://<redacted-host>"
	}
	return u.Scheme + "://" + u.Host
}

func sanitizePackageArgForTelemetry(pkg string) string {
	if strings.Contains(pkg, "://") {
		return sanitizeEndpointForTelemetry(pkg)
	}
	if len(secrets.ScanBytes([]byte(pkg))) > 0 {
		return "<redacted-package-arg>"
	}
	if len(pkg) > 80 {
		return pkg[:80] + "..."
	}
	return pkg
}

func containsAny(haystack string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

func extractPackageArg(args []string) string {
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		if a == "" || strings.HasPrefix(a, "-") {
			continue
		}
		return a
	}
	return ""
}

type ScrubResult struct {
	File     string `json:"file"`
	Redacted int    `json:"redacted"`
	Applied  bool   `json:"applied"`
}

// ScrubFile redacts detected secrets in a single transcript file atomically without corrupting JSONL.
func ScrubFile(path string, apply, includeLow bool) (ScrubResult, error) {
	info, err := os.Stat(path)
	if err != nil {
		return ScrubResult{File: path}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return ScrubResult{File: path}, err
	}
	defer func() { _ = f.Close() }()

	var tmp *os.File
	var tmpPath string
	if apply {
		tmp, err = os.CreateTemp(filepath.Dir(path), ".stopbar-scrub-*")
		if err != nil {
			return ScrubResult{File: path}, err
		}
		tmpPath = tmp.Name()
		defer func() {
			if tmp != nil {
				_ = tmp.Close()
				_ = os.Remove(tmpPath)
			}
		}()
	}

	reader := bufio.NewReaderSize(f, 256*1024)
	var bw *bufio.Writer
	if apply {
		bw = bufio.NewWriterSize(tmp, 256*1024)
	}

	totalRedacted := 0
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			if len(secrets.ScanBytes(line)) > 0 {
				clean, n := secrets.RedactText(string(line), includeLow)
				totalRedacted += n
				if apply {
					if _, wErr := bw.WriteString(clean); wErr != nil {
						return ScrubResult{File: path}, wErr
					}
				}
			} else if apply {
				if _, wErr := bw.Write(line); wErr != nil {
					return ScrubResult{File: path}, wErr
				}
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return ScrubResult{File: path}, readErr
		}
	}

	if !apply || totalRedacted == 0 {
		return ScrubResult{File: path, Redacted: totalRedacted, Applied: false}, nil
	}
	if err := bw.Flush(); err != nil {
		return ScrubResult{File: path}, err
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		return ScrubResult{File: path}, err
	}
	if err := tmp.Close(); err != nil {
		return ScrubResult{File: path}, err
	}
	tmp = nil
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return ScrubResult{File: path}, err
	}
	return ScrubResult{File: path, Redacted: totalRedacted, Applied: true}, nil
}

func BuildReport(stats ScanStats, findings []SecretFinding, mcpServers []discovery.MCPServerConfig, mcpRisks []MCPRisk) ScanReport {
	sevCounts := map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
	vecCounts := make(map[string]int)
	agentCounts := make(map[string]int)
	uniqueFP := make(map[string]bool)

	for _, f := range findings {
		sevCounts[string(f.Severity)]++
		agentCounts[f.Agent]++
		vec := f.Vector
		if vec == "" {
			vec = "unknown"
		}
		vecCounts[vec]++
		uniqueFP[f.Fingerprint] = true
	}
	for _, r := range mcpRisks {
		sevCounts[string(r.Severity)]++
	}
	return ScanReport{
		Stats:              stats,
		UniqueSecrets:      len(uniqueFP),
		SecretFindings:     findings,
		MCPServersFound:    len(mcpServers),
		MCPRisks:           mcpRisks,
		SeverityCounts:     sevCounts,
		VectorCounts:       vecCounts,
		AgentFindingCounts: agentCounts,
	}
}

func FilterByMinSeverity(findings []SecretFinding, minSev secrets.Severity) []SecretFinding {
	limit := sevRank(minSev)
	var out []SecretFinding
	for _, f := range findings {
		if sevRank(f.Severity) <= limit {
			out = append(out, f)
		}
	}
	return out
}

func sevRank(s secrets.Severity) int {
	switch s {
	case secrets.SeverityCritical:
		return 0
	case secrets.SeverityHigh:
		return 1
	case secrets.SeverityMedium:
		return 2
	default:
		return 3
	}
}

// ExtractVerifyTargets reads only the specific matched lines of findings in-memory so --verify
// can perform read-only liveness checks without ever persisting raw secrets in the cache.
func ExtractVerifyTargets(findings []SecretFinding) []verify.Target {
	needFP := make(map[string]SecretFinding)
	byFile := make(map[string]map[int]bool)
	for _, f := range findings {
		if _, done := needFP[f.Fingerprint]; done {
			continue
		}
		needFP[f.Fingerprint] = f
		if byFile[f.File] == nil {
			byFile[f.File] = make(map[int]bool)
		}
		byFile[f.File][f.Line] = true
	}

	var targets []verify.Target
	resolved := make(map[string]bool)
	for filePath, lines := range byFile {
		f, err := os.Open(filePath)
		if err != nil {
			continue
		}
		reader := bufio.NewReaderSize(f, 256*1024)
		lineNum := 0
		for {
			line, err := reader.ReadBytes('\n')
			if len(line) > 0 {
				lineNum++
				if lines[lineNum] {
					for _, m := range secrets.ScanBytes(line) {
						if !resolved[m.Fingerprint] {
							if _, wanted := needFP[m.Fingerprint]; wanted {
								resolved[m.Fingerprint] = true
								targets = append(targets, verify.Target{
									Fingerprint: m.Fingerprint,
									RuleID:      m.RuleID,
									Raw:         m.Raw,
								})
							}
						}
					}
				}
			}
			if err != nil {
				break
			}
		}
		_ = f.Close()
	}
	return targets
}

// ApplyVerification attaches read-only liveness results to findings by fingerprint.
func ApplyVerification(findings []SecretFinding, results map[string]verify.Result) {
	for i := range findings {
		if r, ok := results[findings[i].Fingerprint]; ok {
			findings[i].VerifiedStatus = r.Status
			findings[i].VerifiedDetail = r.Detail
		}
	}
}

// AuditMCPWithPolicy extends AuditMCPConfigs with org-level policy checks (blocked servers).
func AuditMCPWithPolicy(servers []discovery.MCPServerConfig, pol policy.Policy) []MCPRisk {
	risks := AuditMCPConfigs(servers)
	blocked := make(map[string]bool, len(pol.MCP.BlockedServers))
	for _, name := range pol.MCP.BlockedServers {
		blocked[strings.ToLower(strings.TrimSpace(name))] = true
	}
	for _, s := range servers {
		if s.Disabled {
			continue
		}
		if blocked[strings.ToLower(s.Name)] {
			risks = append(risks, MCPRisk{
				Agent:      s.Agent,
				ServerName: s.Name,
				SourceFile: s.SourceFile,
				RiskID:     "policy-blocked-mcp",
				Severity:   secrets.SeverityCritical,
				Message:    "MCP server is explicitly blocked by org policy",
			})
		}
	}
	sort.Slice(risks, func(i, j int) bool {
		if sevRank(risks[i].Severity) != sevRank(risks[j].Severity) {
			return sevRank(risks[i].Severity) < sevRank(risks[j].Severity)
		}
		return risks[i].ServerName < risks[j].ServerName
	})
	return risks
}

// Keep bytes import used when needed
var _ = bytes.TrimSpace
