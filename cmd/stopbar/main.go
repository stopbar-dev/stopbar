package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/stopbar-dev/stopbar/internal/cache"
	"github.com/stopbar-dev/stopbar/internal/cloudclient"
	"github.com/stopbar-dev/stopbar/internal/discovery"
	"github.com/stopbar-dev/stopbar/internal/mcp"
	"github.com/stopbar-dev/stopbar/internal/policy"
	"github.com/stopbar-dev/stopbar/internal/scanner"
	"github.com/stopbar-dev/stopbar/internal/verify"
)

var version = "0.2.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr, false)
		return 2
	}
	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "protect":
		return runProtect(args[1:], stdout, stderr)
	case "status":
		return runStatus(args[1:], stdout, stderr)
	case "scrub":
		return runScrub(args[1:], stdout, stderr)
	case "mcp":
		return runMCP(args[1:], stdout, stderr)
	case "hook":
		return runHook(args[1:], stdin, stdout, stderr)
	case "apply":
		return runApply(args[1:], stdout, stderr)
	case "doctor", "prove":
		return runDoctor(args[1:], stdout, stderr)
	case "trust":
		return runTrust(args[1:], stdout, stderr)
	case "run":
		return runExec(args[1:], stdin, stdout, stderr)
	case "policy":
		return runPolicy(args[1:], stdout, stderr)
	case "setup":
		return runSetup(args[1:], stdout, stderr)
	case "daemon":
		return runDaemon(args[1:], stdout, stderr)
	case "enroll":
		return runEnroll(args[1:], stdout, stderr)
	case "sync":
		return runSync(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		_, _ = fmt.Fprintf(stdout, "stopbar %s\n", version)
		return 0
	case "-h", "--help", "help":
		showAll := len(args) > 1 && (args[1] == "--all" || args[1] == "-all" || args[1] == "all")
		usage(stdout, showAll)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		usage(stderr, false)
		return 2
	}
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "Output structured JSON report")
	projectDir := fs.String("project", "", "Optional project directory to check .mcp.json and stopbar.yaml")
	showAll := fs.Bool("all", false, "Show every occurrence (default groups by unique secret fingerprint)")
	minSevStr := fs.String("min-severity", "MEDIUM", "Minimum severity to report: CRITICAL, HIGH, MEDIUM, LOW")
	noCache := fs.Bool("no-cache", false, "Force a full cold scan ignoring the incremental watermark cache")
	doVerify := fs.Bool("verify", false, "Opt-in: perform read-only vendor API checks to flag ACTIVE vs REVOKED keys")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	home, err := os.UserHomeDir()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: cannot resolve home dir: %v\n", err)
		return 1
	}

	pol := policy.LoadEffective(*projectDir)
	minSev := parseSeverity(*minSevStr)
	cachePath := cache.DefaultPath()
	var prevCache *cache.State
	if !*noCache {
		prevCache = cache.Load(cachePath)
	}

	start := time.Now()
	targets := discovery.DiscoverTranscripts(home)
	scanProject := *projectDir
	if scanProject == "" {
		scanProject, _ = os.Getwd()
	}
	targets = append(targets, discovery.DiscoverProjectAgentFiles(scanProject)...)
	allFindings, stats, nextCache := scanner.ScanFiles(targets, prevCache)
	_ = cache.Save(cachePath, nextCache)

	findings := scanner.FilterByMinSeverity(allFindings, minSev)
	activeCount, revokedCount := 0, 0
	if *doVerify && len(findings) > 0 {
		vTargets := scanner.ExtractVerifyTargets(findings)
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		vRes := verify.New().VerifyBatch(ctx, vTargets)
		cancel()
		scanner.ApplyVerification(findings, vRes)
		for _, r := range vRes {
			switch r.Status {
			case verify.StatusActive:
				activeCount++
			case verify.StatusRevoked:
				revokedCount++
			}
		}
	}

	mcpServers := discovery.DiscoverMCPConfigs(home, *projectDir)
	mcpRisks := scanner.AuditMCPWithPolicy(mcpServers, pol)
	report := scanner.BuildReport(stats, findings, mcpServers, mcpRisks)

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return 0
	}

	elapsed := time.Since(start).Round(time.Millisecond)
	cacheNote := fmt.Sprintf("cold read %.1f MB", float64(stats.BytesReadFromDisk)/(1024*1024))
	if stats.FilesFromCache > 0 || stats.FilesIncremental > 0 {
		cacheNote = fmt.Sprintf("%d cached, %d incremental, read %.1f MB of %.1f MB",
			stats.FilesFromCache, stats.FilesIncremental,
			float64(stats.BytesReadFromDisk)/(1024*1024), float64(stats.BytesTotal)/(1024*1024))
	}

	_, _ = fmt.Fprintf(stdout, "\nstopbar scan — completed in %s (%s)\n", elapsed, cacheNote)
	_, _ = fmt.Fprintf(stdout, "══════════════════════════════════════════════════════════════════\n")
	_, _ = fmt.Fprintf(stdout, "  Transcripts scanned : %d files (%.1f MB)\n", stats.FilesScanned, float64(stats.BytesTotal)/(1024*1024))
	_, _ = fmt.Fprintf(stdout, "  MCP servers found   : %d configured across local agents\n", report.MCPServersFound)
	_, _ = fmt.Fprintf(stdout, "  Leaked secrets      : %d unique (%d occurrences >= %s)\n", report.UniqueSecrets, len(report.SecretFindings), minSev)
	if *doVerify {
		_, _ = fmt.Fprintf(stdout, "  Live key check      : ACTIVE=%d  REVOKED=%d  (read-only vendor verification)\n", activeCount, revokedCount)
	}
	_, _ = fmt.Fprintf(stdout, "  MCP security risks  : %d\n", len(report.MCPRisks))
	_, _ = fmt.Fprintf(stdout, "  Severity breakdown  : CRITICAL=%d  HIGH=%d  MEDIUM=%d  LOW=%d\n",
		report.SeverityCounts["CRITICAL"], report.SeverityCounts["HIGH"], report.SeverityCounts["MEDIUM"], report.SeverityCounts["LOW"])

	if len(report.VectorCounts) > 0 {
		_, _ = fmt.Fprintf(stdout, "  Leak vectors        : %s\n", formatMapCounts(report.VectorCounts))
	}
	_, _ = fmt.Fprintln(stdout)

	if len(report.SecretFindings) > 0 {
		_, _ = fmt.Fprintf(stdout, "1. PLAINTEXT SECRETS IN LOCAL AGENT TRANSCRIPTS\n")
		_, _ = fmt.Fprintf(stdout, "──────────────────────────────────────────────────────────────────\n")
		if *showAll {
			for _, f := range report.SecretFindings {
				_, _ = fmt.Fprintf(stdout, "  [%-8s]%s %-30s %s\n", f.Severity, verifyTag(f.VerifiedStatus), f.RuleName, f.Masked)
				_, _ = fmt.Fprintf(stdout, "             agent=%s  vector=%s  project=%s  file=%s:%d\n",
					f.Agent, f.Vector, nonEmpty(f.Project, "-"), shortHome(home, f.File), f.Line)
			}
		} else {
			groups := groupFindings(report.SecretFindings)
			for _, g := range groups {
				projStr := ""
				if len(g.projects) > 0 {
					projStr = "  project=" + strings.Join(mapKeys(g.projects), ",")
				}
				detailStr := ""
				if g.first.VerifiedDetail != "" {
					detailStr = " (" + g.first.VerifiedDetail + ")"
				}
				_, _ = fmt.Fprintf(stdout, "  [%-8s]%s %-30s %s%s\n", g.first.Severity, verifyTag(g.first.VerifiedStatus), g.first.RuleName, g.first.Masked, detailStr)
				_, _ = fmt.Fprintf(stdout, "             seen %dx in %d file(s) [%s]  vector=%s%s\n",
					g.count, len(g.files), strings.Join(mapKeys(g.agents), ", "), strings.Join(mapKeys(g.vectors), ","), projStr)
				_, _ = fmt.Fprintf(stdout, "             e.g. %s:%d\n", shortHome(home, g.first.File), g.first.Line)
			}
		}
		_, _ = fmt.Fprintln(stdout)
	}

	if len(report.MCPRisks) > 0 {
		_, _ = fmt.Fprintf(stdout, "2. MCP CONFIG, SUPPLY-CHAIN & TOXIC COMBINATION RISKS\n")
		_, _ = fmt.Fprintf(stdout, "──────────────────────────────────────────────────────────────────\n")
		for _, r := range report.MCPRisks {
			_, _ = fmt.Fprintf(stdout, "  [%-8s] %s (%s)\n", r.Severity, r.ServerName, r.Agent)
			_, _ = fmt.Fprintf(stdout, "             %s\n", r.Message)
			_, _ = fmt.Fprintf(stdout, "             config=%s\n", shortHome(home, r.SourceFile))
		}
		_, _ = fmt.Fprintln(stdout)
	}

	if len(report.SecretFindings) == 0 && len(report.MCPRisks) == 0 {
		_, _ = fmt.Fprintf(stdout, "  Clean — zero leaked secrets or MCP risks detected.\n")
		_, _ = fmt.Fprintf(stdout, "  Next step: stopbar status\n\n")
	} else {
		_, _ = fmt.Fprintf(stdout, "Next steps:\n")
		if len(report.SecretFindings) > 0 {
			_, _ = fmt.Fprintf(stdout, "  • Scrub leaks & protect agents : stopbar protect --scrub\n")
			_, _ = fmt.Fprintf(stdout, "  • Add hooks without scrubbing  : stopbar protect\n")
		} else if len(report.MCPRisks) > 0 {
			_, _ = fmt.Fprintf(stdout, "  • Protect agents & verify      : stopbar protect\n")
		}
		_, _ = fmt.Fprintln(stdout)
	}
	return 0
}

func runScrub(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scrub", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "", "Single transcript file to scrub")
	all := fs.Bool("all", false, "Scrub all discovered local agent transcripts")
	apply := fs.Bool("apply", false, "Write redacted files atomically (default is dry-run)")
	includeLow := fs.Bool("include-low", false, "Also redact LOW severity local/Docker DB URLs")
	noSync := fs.Bool("no-sync", false, "Skip automatic Stopbar Cloud sync after scrubbing")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *filePath == "" && !*all {
		_, _ = fmt.Fprintln(stderr, "usage: stopbar scrub [--file <path> | --all] [--apply]")
		return 2
	}

	var files []string
	if *filePath != "" {
		files = []string{*filePath}
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		for _, t := range discovery.DiscoverScrubTargets(home) {
			files = append(files, t.Path)
		}
	}

	mode := "DRY-RUN"
	if *apply {
		mode = "APPLIED"
	}
	totalFiles := 0
	totalSecrets := 0
	errCount := 0
	for _, f := range files {
		res, err := scanner.ScrubFile(f, *apply, *includeLow)
		if err != nil {
			errCount++
			_, _ = fmt.Fprintf(stderr, "  error scrubbing %s: %v\n", f, err)
			continue
		}
		if res.Redacted > 0 {
			totalFiles++
			totalSecrets += res.Redacted
			_, _ = fmt.Fprintf(stdout, "  [%s] %3d secret(s) -> %s\n", mode, res.Redacted, f)
		}
	}
	_, _ = fmt.Fprintf(stdout, "\nSummary (%s): %d secret occurrences across %d file(s).\n", mode, totalSecrets, totalFiles)
	if !*apply && totalSecrets > 0 {
		_, _ = fmt.Fprintf(stdout, "Re-run with --apply to redact in place.\n")
	}
	if *apply && errCount == 0 && !*noSync {
		if _, credErr := cloudclient.LoadCredentials(cloudclient.DefaultCredentialsPath()); credErr == nil {
			if syncCode := runSync([]string{"-quiet"}, stdout, stderr); syncCode == 0 {
				_, _ = fmt.Fprintln(stdout, "Synced clean status to Stopbar Cloud.")
			}
		}
	}
	if errCount > 0 {
		return 1
	}
	return 0
}

func runMCP(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: stopbar mcp <lock|verify> [--project <dir>] [--lock mcp.lock.json]")
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("mcp "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	projectDir := fs.String("project", "", "Project directory containing .mcp.json")
	lockPath := fs.String("lock", "mcp.lock.json", "Path to MCP schema lockfile")
	serverFilter := fs.String("server", "", "Only probe a single named MCP server")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	home, _ := os.UserHomeDir()
	servers := discovery.DiscoverMCPConfigs(home, *projectDir)
	var targetServers []discovery.MCPServerConfig
	for _, s := range servers {
		if s.Disabled {
			continue
		}
		if *serverFilter != "" && s.Name != *serverFilter {
			continue
		}
		targetServers = append(targetServers, s)
	}

	var locked []mcp.LockedServer
	for _, s := range targetServers {
		ls, err := mcp.ProbeServer(context.Background(), s)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "  [skip] %-24s (%s, %s): %v\n", s.Name, s.Agent, s.Transport, err)
			continue
		}
		locked = append(locked, *ls)
		_, _ = fmt.Fprintf(stdout, "  [probed] %-24s %-5s %2d tools  caps=[%s]  sha256=%s\n",
			ls.Name, ls.Transport, ls.ToolCount, strings.Join(ls.Capabilities, ","), ls.ServerHash[:16])
		for _, t := range ls.Tools {
			if len(t.PoisoningSignals) > 0 {
				_, _ = fmt.Fprintf(stdout, "           WARNING tool %q triggered poisoning signals: %s\n", t.Name, strings.Join(t.PoisoningSignals, ", "))
			}
		}
	}

	actual := mcp.Lockfile{Version: 1, GeneratedAt: time.Now().UTC(), Servers: locked}
	switch sub {
	case "lock":
		raw, _ := json.MarshalIndent(actual, "", "  ")
		if err := os.WriteFile(*lockPath, append(raw, '\n'), 0o644); err != nil {
			_, _ = fmt.Fprintf(stderr, "write lockfile failed: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "\nWrote %s (%d server(s) locked).\n", *lockPath, len(locked))
		return 0
	case "verify":
		raw, err := os.ReadFile(*lockPath)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "read lockfile %s failed: %v\n", *lockPath, err)
			return 1
		}
		var expected mcp.Lockfile
		if err := json.Unmarshal(raw, &expected); err != nil {
			_, _ = fmt.Fprintf(stderr, "invalid lockfile JSON: %v\n", err)
			return 1
		}
		drifts := mcp.DiffLockfiles(expected, actual)
		if len(drifts) == 0 {
			_, _ = fmt.Fprintf(stdout, "\nPASS: all %d locked MCP server schemas match %s.\n", len(expected.Servers), *lockPath)
			return 0
		}
		_, _ = fmt.Fprintf(stderr, "\nFAIL: detected %d MCP schema drift / rug-pull issue(s):\n", len(drifts))
		for _, d := range drifts {
			_, _ = fmt.Fprintf(stderr, "  [%s] server=%s tool=%s — %s\n", strings.ToUpper(d.Kind), d.Server, d.Tool, d.Detail)
		}
		return 1
	default:
		_, _ = fmt.Fprintf(stderr, "unknown mcp subcommand %q (use lock or verify)\n", sub)
		return 2
	}
}
