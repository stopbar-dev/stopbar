package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/stopbar-dev/stopbar/internal/cache"
	"github.com/stopbar-dev/stopbar/internal/cloudclient"
	"github.com/stopbar-dev/stopbar/internal/daemon"
	"github.com/stopbar-dev/stopbar/internal/discovery"
	"github.com/stopbar-dev/stopbar/internal/doctor"
	"github.com/stopbar-dev/stopbar/internal/harness"
	"github.com/stopbar-dev/stopbar/internal/hook"
	"github.com/stopbar-dev/stopbar/internal/mcp"
	"github.com/stopbar-dev/stopbar/internal/policy"
	"github.com/stopbar-dev/stopbar/internal/scanner"
	"github.com/stopbar-dev/stopbar/internal/secrets"
	"github.com/stopbar-dev/stopbar/internal/verify"
)

type findingGroup struct {
	first    scanner.SecretFinding
	count    int
	files    map[string]bool
	agents   map[string]bool
	vectors  map[string]bool
	projects map[string]bool
}

func groupFindings(findings []scanner.SecretFinding) []*findingGroup {
	byFP := make(map[string]*findingGroup)
	var order []string
	for _, f := range findings {
		g, ok := byFP[f.Fingerprint]
		if !ok {
			g = &findingGroup{
				first:    f,
				files:    map[string]bool{},
				agents:   map[string]bool{},
				vectors:  map[string]bool{},
				projects: map[string]bool{},
			}
			byFP[f.Fingerprint] = g
			order = append(order, f.Fingerprint)
		}
		g.count++
		g.files[f.File] = true
		g.agents[f.Agent] = true
		if f.Vector != "" {
			g.vectors[f.Vector] = true
		}
		if f.Project != "" {
			g.projects[f.Project] = true
		}
	}
	out := make([]*findingGroup, 0, len(order))
	for _, fp := range order {
		out = append(out, byFP[fp])
	}
	return out
}

// runProtect is the single front-door command to protect a developer laptop:
// optional transcript scrub, optional Cloud enrollment, hook installation,
// live verification, and automatic background sync when enrolled.
func runProtect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("protect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	doScrub := fs.Bool("scrub", false, "Redact leaked secrets in local transcripts before installing hooks")
	apiURL := fs.String("url", envOr("STOPBAR_API_URL", "https://app.stopbar.dev"), "Stopbar Control Plane URL")
	token := fs.String("token", os.Getenv("STOPBAR_ENROLL_TOKEN"), "Organization enrollment token (optional)")
	allHarnesses := fs.Bool("all", false, "Configure Claude Code, Cursor, and Codex even if not yet installed")
	skipDaemon := fs.Bool("no-daemon", false, "Skip installing the 15-minute background sync agent")
	noApplyKit := fs.Bool("no-apply-kit", false, "Do not merge org Managed MCPs or Team Rules into local harness configs")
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
	cwd, _ := os.Getwd()
	pol := policy.LoadEffective(cwd)

	// 1. Optional in-place redaction (defer sync until step 5).
	if *doScrub {
		if code := runScrub([]string{"--all", "--apply", "--no-sync"}, stdout, stderr); code != 0 {
			return code
		}
	}

	// 2. Optional Cloud enrollment.
	if strings.TrimSpace(*token) != "" {
		if code := runEnroll([]string{"-url", *apiURL, "-token", *token}, stdout, stderr); code != 0 {
			return code
		}
	}

	// 3. Install native hooks & deny rules across detected agents.
	applyArgs := []string{}
	if *allHarnesses {
		applyArgs = append(applyArgs, "-all")
	}
	if code := runApply(applyArgs, stdout, stderr); code != 0 {
		if hCode := runHook([]string{"install"}, nil, stdout, stderr); hCode != 0 {
			return hCode
		}
	}

	// 4. Compact live verification summary.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	rep := doctor.Run(ctx, home, pol, "")
	cancel()

	_, _ = fmt.Fprintln(stdout, "\nHook verification:")
	installedCount := 0
	for _, hr := range rep.Harnesses {
		if !hr.Installed {
			continue
		}
		installedCount++
		verdict := string(hr.Status)
		if hr.TotalProbes > 0 {
			verdict = fmt.Sprintf("%s (%d/%d probes passed)", hr.Status, hr.PassedProbes, hr.TotalProbes)
		}
		_, _ = fmt.Fprintf(stdout, "  • %-14s %s\n", hr.DisplayName, verdict)
	}
	if installedCount == 0 {
		_, _ = fmt.Fprintln(stdout, "  • No supported coding agents detected yet (pass --all to pre-configure).")
	}

	// 5. If enrolled in Stopbar Cloud, enable 15m background sync and push fresh posture.
	if _, credErr := cloudclient.LoadCredentials(cloudclient.DefaultCredentialsPath()); credErr == nil {
		if !*skipDaemon {
			if code := runDaemon([]string{"install"}, stdout, stderr); code != 0 {
				_, _ = fmt.Fprintln(stderr, "warning: background daemon setup skipped; hook auto-sync remains active")
			}
		}
		syncArgs := []string{}
		if *noApplyKit {
			syncArgs = append(syncArgs, "-no-apply-kit")
		}
		return runSync(syncArgs, stdout, stderr)
	}
	return 0
}

// runStatus prints a compact protection card: hook status, leak count, and Cloud sync state.
func runStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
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
	cwd, _ := os.Getwd()
	pol := policy.LoadEffective(cwd)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	rep := doctor.Run(ctx, home, pol, "")
	cancel()

	cachePath := cache.DefaultPath()
	prevCache := cache.Load(cachePath)
	targets := discovery.DiscoverTranscripts(home)
	allFindings, stats, nextCache := scanner.ScanFiles(targets, prevCache)
	_ = cache.Save(cachePath, nextCache)
	findings := scanner.FilterByMinSeverity(allFindings, secrets.SeverityMedium)
	groups := groupFindings(findings)

	_, _ = fmt.Fprintf(stdout, "\nStopbar Status (v%s)\n", version)
	_, _ = fmt.Fprintln(stdout, "──────────────────────────────────────────")
	_, _ = fmt.Fprintln(stdout, "Agents:")
	installedCount := 0
	for _, hr := range rep.Harnesses {
		if !hr.Installed {
			continue
		}
		installedCount++
		verdict := string(hr.Status)
		if hr.TotalProbes > 0 {
			verdict = fmt.Sprintf("%s (%d/%d)", hr.Status, hr.PassedProbes, hr.TotalProbes)
		}
		_, _ = fmt.Fprintf(stdout, "  %-14s %s\n", hr.DisplayName, verdict)
	}
	if installedCount == 0 {
		_, _ = fmt.Fprintln(stdout, "  None detected (run `stopbar protect --all` to pre-configure)")
	}

	_, _ = fmt.Fprintf(stdout, "Transcripts:   %d scanned, %d unique leak(s) (>= MEDIUM)\n", stats.FilesScanned, len(groups))

	creds, credErr := cloudclient.LoadCredentials(cloudclient.DefaultCredentialsPath())
	if credErr != nil {
		_, _ = fmt.Fprintln(stdout, "Cloud sync:    Not connected (run `stopbar protect -token <org_token>`)")
	} else {
		dSt := daemon.Status(home)
		lastSync := "never"
		if info, statErr := os.Stat(filepath.Join(home, ".cache", "stopbar", "last_sync")); statErr == nil {
			lastSync = info.ModTime().UTC().Format(time.RFC3339)
		}
		_, _ = fmt.Fprintf(stdout, "Cloud sync:    Connected to %s (%s)\n", nonEmpty(creds.OrgName, creds.APIURL), creds.APIURL)
		_, _ = fmt.Fprintf(stdout, "  Background:  %s (%s) · last sync %s\n", boolBadge(dSt.Installed), dSt.Platform, lastSync)
	}
	_, _ = fmt.Fprintln(stdout)
	return 0
}

// runSetup performs 1-command Day-1 laptop onboarding: enroll + hooks + 15m background sync + initial sync.
func runSetup(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	apiURL := fs.String("url", envOr("STOPBAR_API_URL", "https://app.stopbar.dev"), "Stopbar Control Plane URL")
	token := fs.String("token", os.Getenv("STOPBAR_ENROLL_TOKEN"), "Organization enrollment token")
	skipDaemon := fs.Bool("no-daemon", false, "Skip installing the 15-minute background sync agent")
	noApplyKit := fs.Bool("no-apply-kit", false, "Do not merge org Managed MCPs or Team Rules into local harness configs")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*token) == "" {
		_, _ = fmt.Fprintln(stderr, "error: -token (or STOPBAR_ENROLL_TOKEN) is required")
		return 2
	}
	if code := runEnroll([]string{"-url", *apiURL, "-token", *token}, stdout, stderr); code != 0 {
		return code
	}
	if code := runApply([]string{}, stdout, stderr); code != 0 {
		if code := runHook([]string{"install"}, nil, stdout, stderr); code != 0 {
			return code
		}
	}
	if !*skipDaemon {
		if code := runDaemon([]string{"install"}, stdout, stderr); code != 0 {
			_, _ = fmt.Fprintln(stderr, "warning: background daemon setup skipped; hook auto-sync remains active")
		}
	}
	syncArgs := []string{}
	if *noApplyKit {
		syncArgs = append(syncArgs, "-no-apply-kit")
	}
	return runSync(syncArgs, stdout, stderr)
}

func runDaemon(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: stopbar daemon <install|uninstall|status>")
		return 2
	}
	home, _ := os.UserHomeDir()
	switch args[0] {
	case "-h", "--help", "help":
		_, _ = fmt.Fprintln(stdout, "usage: stopbar daemon <install|uninstall|status>")
		return 0
	case "install":
		exe, err := os.Executable()
		if err != nil {
			exe = "stopbar"
		}
		cfgPath, err := daemon.Install(home, exe)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "daemon install failed: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Installed automatic 15-minute background sync -> %s\n", shortHome(home, cfgPath))
		return 0
	case "uninstall":
		if err := daemon.Uninstall(home); err != nil {
			_, _ = fmt.Fprintf(stderr, "daemon uninstall failed: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "Removed automatic background sync agent.")
		return 0
	case "status":
		st := daemon.Status(home)
		_, _ = fmt.Fprintf(stdout, "Background sync (%s): %s (%s)\n", st.Platform, boolBadge(st.Installed), shortHome(home, st.Config))
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown daemon subcommand %q (use install, uninstall, or status)\n", args[0])
		return 2
	}
}

func runHook(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: stopbar hook <check|install|uninstall|status>")
		return 2
	}
	home, _ := os.UserHomeDir()
	switch args[0] {
	case "-h", "--help", "help":
		_, _ = fmt.Fprintln(stdout, "usage: stopbar hook <check|install|uninstall|status>")
		return 0
	case "check":
		cwd, _ := os.Getwd()
		pol := policy.LoadEffective(cwd)
		dec := hook.EvaluateWithPolicy(stdin, pol)
		if dec.Block || dec.Audit {
			action := "audited"
			if dec.Block {
				action = "blocked"
			}
			hook.RecordEvent(home, hook.EventRecord{
				Timestamp:     time.Now().UTC(),
				Action:        action,
				Tool:          dec.Tool,
				RuleKind:      dec.RuleKind,
				TargetSummary: dec.TargetSummary,
			})
		}
		if exe, err := os.Executable(); err == nil {
			hook.TriggerStaleSyncIfNeeded(home, exe)
		}
		if dec.PostToolWithhold {
			if dec.StdoutJSON != "" {
				_, _ = fmt.Fprintln(stdout, dec.StdoutJSON)
			}
			return 0
		}
		if dec.Block {
			if dec.StdoutJSON != "" {
				_, _ = fmt.Fprintln(stdout, dec.StdoutJSON)
			}
			_, _ = fmt.Fprintln(stderr, dec.Reason)
			return 2
		}
		if dec.StdoutJSON != "" {
			_, _ = fmt.Fprintln(stdout, dec.StdoutJSON)
		}
		if dec.Audit && dec.Reason != "" {
			_, _ = fmt.Fprintln(stderr, dec.Reason)
		}
		return 0
	case "install":
		fs := flag.NewFlagSet("hook install", flag.ContinueOnError)
		fs.SetOutput(stderr)
		withCursor := fs.Bool("cursor", false, "Also install Cursor hooks (~/.cursor/hooks.json)")
		withCodex := fs.Bool("codex", false, "Also install Codex CLI hooks (~/.codex/hooks.json)")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		exe, err := os.Executable()
		if err != nil {
			exe = "stopbar"
		}
		claudePath := filepath.Join(home, ".claude", "settings.json")
		backup, err := hook.InstallClaudeCodeHooks(claudePath, exe)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "claude hook install failed: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Installed Claude Code PreToolUse + UserPromptSubmit hooks -> %s\n", shortHome(home, claudePath))
		if backup != "" {
			_, _ = fmt.Fprintf(stdout, "Backup saved -> %s\n", shortHome(home, backup))
		}
		cursorDir := filepath.Join(home, ".cursor")
		if _, err := os.Stat(cursorDir); err == nil || *withCursor {
			cursorPath := filepath.Join(cursorDir, "hooks.json")
			if cBak, err := hook.InstallCursorHooks(cursorPath, exe); err == nil {
				_, _ = fmt.Fprintf(stdout, "Installed Cursor fail-closed hooks -> %s\n", shortHome(home, cursorPath))
				if cBak != "" {
					_, _ = fmt.Fprintf(stdout, "Backup saved -> %s\n", shortHome(home, cBak))
				}
			}
		}
		codexDir := filepath.Join(home, ".codex")
		if _, err := os.Stat(codexDir); err == nil || *withCodex {
			codexPath := filepath.Join(codexDir, "hooks.json")
			if xBak, err := hook.InstallCodexHooks(codexPath, exe); err == nil {
				_, _ = fmt.Fprintf(stdout, "Installed Codex CLI PreToolUse + UserPromptSubmit hooks -> %s\n", shortHome(home, codexPath))
				if xBak != "" {
					_, _ = fmt.Fprintf(stdout, "Backup saved -> %s\n", shortHome(home, xBak))
				}
			}
		}
		return 0
	case "uninstall":
		claudePath := filepath.Join(home, ".claude", "settings.json")
		if n, err := hook.UninstallClaudeCodeHooks(claudePath); err == nil && n > 0 {
			_, _ = fmt.Fprintf(stdout, "Removed %d Claude Code hook entry(s) from %s\n", n, shortHome(home, claudePath))
		}
		cursorPath := filepath.Join(home, ".cursor", "hooks.json")
		if n, err := hook.UninstallCursorHooks(cursorPath); err == nil && n > 0 {
			_, _ = fmt.Fprintf(stdout, "Removed %d Cursor hook entry(s) from %s\n", n, shortHome(home, cursorPath))
		}
		codexPath := filepath.Join(home, ".codex", "hooks.json")
		if n, err := hook.UninstallCodexHooks(codexPath); err == nil && n > 0 {
			_, _ = fmt.Fprintf(stdout, "Removed %d Codex CLI hook entry(s) from %s\n", n, shortHome(home, codexPath))
		}
		return 0
	case "status":
		st := hook.DetectStatus(home)
		dSt := daemon.Status(home)
		_, _ = fmt.Fprintf(stdout, "Hook protection status:\n")
		_, _ = fmt.Fprintf(stdout, "  Claude Code     : %s\n", boolBadge(st["claude_code"]))
		_, _ = fmt.Fprintf(stdout, "  Cursor          : %s\n", boolBadge(st["cursor"]))
		_, _ = fmt.Fprintf(stdout, "  Codex CLI       : %s\n", boolBadge(st["codex"]))
		_, _ = fmt.Fprintf(stdout, "  Background Sync : %s (%s)\n", boolBadge(dSt.Installed), dSt.Platform)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown hook subcommand %q (use check, install, uninstall, or status)\n", args[0])
		return 2
	}
}

func runPolicy(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: stopbar policy <show|init>")
		return 2
	}
	cwd, _ := os.Getwd()
	switch args[0] {
	case "-h", "--help", "help":
		_, _ = fmt.Fprintln(stdout, "usage: stopbar policy <show|init>")
		return 0
	case "show":
		pol := policy.LoadEffective(cwd)
		_, _ = fmt.Fprint(stdout, policy.RenderYAML(pol))
		return 0
	case "init":
		fs := flag.NewFlagSet("policy init", flag.ContinueOnError)
		fs.SetOutput(stderr)
		outPath := fs.String("out", "stopbar.yaml", "Output policy YAML file")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if err := policy.SaveFile(*outPath, policy.Default()); err != nil {
			_, _ = fmt.Fprintf(stderr, "write policy failed: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Wrote starter policy to %s\n", *outPath)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown policy subcommand %q (use show or init)\n", args[0])
		return 2
	}
}

func runEnroll(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	apiURL := fs.String("url", envOr("STOPBAR_API_URL", "https://app.stopbar.dev"), "Stopbar Control Plane URL")
	token := fs.String("token", os.Getenv("STOPBAR_ENROLL_TOKEN"), "Organization enrollment token")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*token) == "" {
		_, _ = fmt.Fprintln(stderr, "error: -token (or STOPBAR_ENROLL_TOKEN) is required")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	creds, err := cloudclient.New().Enroll(ctx, *apiURL, *token, version)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "enroll error: %v\n", err)
		return 1
	}
	credPath := cloudclient.DefaultCredentialsPath()
	if err := cloudclient.SaveCredentials(credPath, *creds); err != nil {
		_, _ = fmt.Fprintf(stderr, "save credentials failed: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Enrolled machine %s into %s (%s)\n", creds.MachineID, creds.OrgName, creds.APIURL)
	return 0
}

func runSync(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	fs.SetOutput(stderr)
	doVerify := fs.Bool("verify", false, "Opt-in: check live vendor validity before reporting metadata")
	doProbe := fs.Bool("probe", false, "Opt-in: probe live MCP servers over JSON-RPC to refresh schema hashes")
	noApplyKit := fs.Bool("no-apply-kit", false, "Skip merging org Managed MCPs and Team Rules into local harness configs")
	quiet := fs.Bool("quiet", false, "Suppress informational output (used by background daemon)")
	projectDir := fs.String("project", "", "Optional project directory")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	logOut := stdout
	if *quiet {
		logOut = io.Discard
	}

	creds, err := cloudclient.LoadCredentials(cloudclient.DefaultCredentialsPath())
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "not enrolled (%v) — run `stopbar setup -url <url> -token <token>` first\n", err)
		return 1
	}

	home, _ := os.UserHomeDir()
	client := cloudclient.New()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Pull latest org policy bundle + optional Managed Team Kit (MCPs & rules).
	pol := policy.LoadEffective(*projectDir)
	if remotePol, err := client.FetchPolicy(ctx, creds); err == nil && remotePol != nil {
		_ = policy.SaveFile(policy.DefaultUserPolicyPath(), *remotePol)
		pol = policy.LoadEffective(*projectDir)
		_, _ = fmt.Fprintf(logOut, "Synced org policy (%s, mode=%s)\n", nonEmpty(pol.PolicyID, "default"), pol.HookMode)

		if !*noApplyKit && (len(remotePol.ManagedMCPs) > 0 || len(remotePol.TeamRules) > 0) {
			if applyRes, aErr := harness.ApplyManagedKit(home, remotePol.ManagedMCPs, remotePol.TeamRules); aErr == nil {
				_, _ = fmt.Fprintf(logOut, "Applied Managed Team Kit: %d MCP(s), %d rule(s), %d file(s) updated\n",
					applyRes.MCPsApplied, applyRes.RulesApplied, len(applyRes.FilesTouched))
				// If Managed Team Kit initialized a harness config dir (e.g. ~/.cursor or ~/.codex),
				// ensure its Stopbar hooks are installed too so the workstation stays 100% protected.
				if len(applyRes.FilesTouched) > 0 {
					exe, exeErr := os.Executable()
					if exeErr != nil {
						exe = "stopbar"
					}
					_, _ = doctor.Apply(doctor.ApplyOptions{
						Home:    home,
						BinPath: exe,
						Policy:  pol,
					})
				}
			}
		}
	}

	// 2. Fast incremental local scan + zero-knowledge summary.
	cachePath := cache.DefaultPath()
	prev := cache.Load(cachePath)
	targets := discovery.DiscoverTranscripts(home)
	allFindings, stats, nextCache := scanner.ScanFiles(targets, prev)
	_ = cache.Save(cachePath, nextCache)

	findings := scanner.FilterByMinSeverity(allFindings, secrets.SeverityMedium)
	if *doVerify && len(findings) > 0 {
		vRes := verify.New().VerifyBatch(ctx, scanner.ExtractVerifyTargets(findings))
		scanner.ApplyVerification(findings, vRes)
	}

	groups := groupFindings(findings)
	incSummaries := make([]cloudclient.IncidentSummary, 0, len(groups))
	for _, g := range groups {
		vs := string(g.first.VerifiedStatus)
		if vs == "" {
			vs = "UNVERIFIED"
		}
		incSummaries = append(incSummaries, cloudclient.IncidentSummary{
			Fingerprint:    g.first.Fingerprint,
			RuleID:         g.first.RuleID,
			RuleName:       g.first.RuleName,
			Severity:       string(g.first.Severity),
			Masked:         g.first.Masked,
			VerifiedStatus: vs,
			Vectors:        mapKeys(g.vectors),
			Agents:         mapKeys(g.agents),
			Projects:       mapKeys(g.projects),
			Occurrences:    g.count,
			FileCount:      len(g.files),
		})
	}

	// 3. Discover MCP servers + attach real SHA-256 hashes (from mcp.lock.json, --probe, or deterministic config digest).
	mcpServers := discovery.DiscoverMCPConfigs(home, *projectDir)
	mcpRisks := scanner.AuditMCPWithPolicy(mcpServers, pol)
	lockedByKey := loadLockedMCPIndex(home, *projectDir)

	mcpSummaries := make([]cloudclient.MCPServerSummary, 0, len(mcpServers))
	for _, s := range mcpServers {
		if s.Disabled {
			continue
		}
		sum := cloudclient.MCPServerSummary{
			Name:      s.Name,
			Agent:     s.Agent,
			Transport: s.Transport,
			Pinned:    false,
		}
		key := strings.ToLower(s.Agent + "::" + s.Name)
		if *doProbe {
			if probed, err := mcp.ProbeServer(ctx, s); err == nil && probed != nil {
				lockedByKey[key] = *probed
			}
		}
		if locked, ok := lockedByKey[key]; ok {
			sum.ServerHash = locked.ServerHash
			sum.ToolCount = locked.ToolCount
			sum.Capabilities = locked.Capabilities
			sum.Pinned = true
		} else if locked, ok := lockedByKey[strings.ToLower(s.Name)]; ok {
			sum.ServerHash = locked.ServerHash
			sum.ToolCount = locked.ToolCount
			sum.Capabilities = locked.Capabilities
			sum.Pinned = true
		} else {
			sum.ServerHash = mcp.DeterministicConfigHash(s)
			sum.Pinned = isConfigVersionPinned(s)
		}
		mcpSummaries = append(mcpSummaries, sum)
	}

	riskSummaries := make([]cloudclient.MCPRiskSummary, 0, len(mcpRisks))
	for _, r := range mcpRisks {
		riskSummaries = append(riskSummaries, cloudclient.MCPRiskSummary{
			ServerName: r.ServerName,
			Agent:      r.Agent,
			RiskID:     r.RiskID,
			Severity:   string(r.Severity),
			Message:    r.Message,
		})
	}

	// 4. Drain zero-knowledge prevented/audited hook events.
	drained := hook.DrainEvents(home)
	hookEvents := make([]cloudclient.HookEventSummary, 0, len(drained))
	for _, ev := range drained {
		hookEvents = append(hookEvents, cloudclient.HookEventSummary{
			Timestamp:     ev.Timestamp,
			Action:        ev.Action,
			Tool:          ev.Tool,
			RuleKind:      ev.RuleKind,
			TargetSummary: ev.TargetSummary,
		})
	}

	// 5. Run live doctor verification so Cloud hook coverage reflects proven enforcement, not just config strings.
	docRep := doctor.Run(ctx, home, pol, "")
	verifiedHooks := make(map[string]bool)
	for _, hr := range docRep.Harnesses {
		if !hr.Installed {
			continue
		}
		key := strings.ReplaceAll(hr.Agent, "-", "_")
		if hr.Status == doctor.StatusVerified {
			verifiedHooks[key] = true
		} else if hr.Status == doctor.StatusUnprotected || hr.Status == doctor.StatusDegraded {
			verifiedHooks[key] = false
		}
	}
	if len(verifiedHooks) == 0 {
		verifiedHooks = hook.DetectStatus(home)
	}

	host, _ := os.Hostname()
	payload := cloudclient.CheckInPayload{
		MachineID:    creds.MachineID,
		Hostname:     host,
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		CLIVersion:   version,
		PolicyID:     pol.PolicyID,
		Hooks:        verifiedHooks,
		FilesScanned: stats.FilesScanned,
		Findings:     incSummaries,
		MCPServers:   mcpSummaries,
		MCPRisks:     riskSummaries,
		HookEvents:   hookEvents,
		CheckedInAt:  time.Now().UTC(),
	}
	if err := client.PushCheckIn(ctx, creds, payload); err != nil {
		// Re-queue hook events if check-in failed transiently so zero telemetry is lost.
		for _, ev := range drained {
			hook.RecordEvent(home, ev)
		}
		_, _ = fmt.Fprintf(stderr, "sync check-in failed: %v\n", err)
		return 1
	}
	hook.TouchLastSync(home)
	_, _ = fmt.Fprintf(logOut, "Zero-knowledge check-in complete: %d unique incident(s), %d MCP server(s), %d risk(s), %d hook event(s) reported.\n",
		len(incSummaries), len(mcpSummaries), len(riskSummaries), len(hookEvents))
	return 0
}

func loadLockedMCPIndex(home, projectDir string) map[string]mcp.LockedServer {
	idx := make(map[string]mcp.LockedServer)
	candidates := []string{
		filepath.Join(home, ".config", "stopbar", "mcp.lock.json"),
	}
	if projectDir != "" {
		candidates = append(candidates, filepath.Join(projectDir, "mcp.lock.json"))
	} else if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "mcp.lock.json"))
	}
	for _, p := range candidates {
		lf, err := mcp.LoadLockfile(p)
		if err != nil || lf == nil {
			continue
		}
		for _, srv := range lf.Servers {
			idx[strings.ToLower(srv.Agent+"::"+srv.Name)] = srv
			idx[strings.ToLower(srv.Name)] = srv
		}
	}
	return idx
}

func isConfigVersionPinned(s discovery.MCPServerConfig) bool {
	cmdBase := strings.ToLower(filepath.Base(s.Command))
	if cmdBase == "npx" || cmdBase == "uvx" || cmdBase == "bunx" || cmdBase == "pnpx" {
		joined := strings.Join(s.Args, " ")
		if strings.Contains(joined, "@latest") {
			return false
		}
		for _, arg := range s.Args {
			if strings.HasPrefix(arg, "-") {
				continue
			}
			// Require explicit semver pin (@x.y.z or ==x.y.z) for ephemeral package runners
			if strings.Contains(arg, "==") {
				return true
			}
			if idx := strings.LastIndexByte(arg, '@'); idx > 0 && idx+1 < len(arg) && arg[idx+1] >= '0' && arg[idx+1] <= '9' {
				return true
			}
			return false
		}
		return false
	}
	// Remote HTTP/SSE servers are only considered pinned when verified via mcp.lock.json.
	return false
}

func parseSeverity(s string) secrets.Severity {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return secrets.SeverityCritical
	case "HIGH":
		return secrets.SeverityHigh
	case "LOW":
		return secrets.SeverityLow
	default:
		return secrets.SeverityMedium
	}
}

func verifyTag(s verify.Status) string {
	switch s {
	case verify.StatusActive:
		return " [ACTIVE!]"
	case verify.StatusRevoked:
		return " [REVOKED]"
	case verify.StatusError:
		return " [CHECK-ERR]"
	default:
		return ""
	}
}

func boolBadge(b bool) string {
	if b {
		return "ACTIVE"
	}
	return "NOT INSTALLED"
}

func shortHome(home, p string) string {
	if rel, err := filepath.Rel(home, p); err == nil && !strings.HasPrefix(rel, "..") {
		return "~/" + rel
	}
	return p
}

func mapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func formatMapCounts(m map[string]int) string {
	type kv struct {
		k string
		v int
	}
	var pairs []kv
	for k, v := range m {
		pairs = append(pairs, kv{k, v})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].v != pairs[j].v {
			return pairs[i].v > pairs[j].v
		}
		return pairs[i].k < pairs[j].k
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = fmt.Sprintf("%s=%d", p.k, p.v)
	}
	return strings.Join(parts, "  ")
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}

func usage(w io.Writer, showAll bool) {
	_, _ = fmt.Fprintln(w, `stopbar — Local Secret-Leak Shield for AI Coding Agents

Commands:
  stopbar scan [--verify] [--json]
      Scan Claude Code, Codex, Antigravity & Cursor transcripts + MCP configs for leaks.

  stopbar protect [--scrub] [-token <org_token>] [-url <api_url>] [--all]
      Install secret-blocking hooks, verify they work, optionally scrub leaks, and connect Cloud.

  stopbar status
      Show agent hook protection, leaked secret count, and Stopbar Cloud sync status.`)
	if !showAll {
		_, _ = fmt.Fprintln(w, `
Run "stopbar help --all" to see advanced and plumbing commands.`)
		return
	}
	_, _ = fmt.Fprintln(w, `
Advanced commands:
  stopbar setup -url <api_url> -token <org_token>
      1-command onboarding: enroll laptop, install hooks, enable 15m auto-sync, and sync org kit.

  stopbar scrub [--file <path> | --all] [--apply] [--no-sync]
      Safely redact leaked secrets in local agent transcripts (dry-run by default).

  stopbar mcp <lock|verify> [--project <dir>] [--lock mcp.lock.json]
      Probe stdio & HTTP/SSE MCP servers, classify tool blast radius, detect poisoning & drift.

  stopbar apply [--all] [--dry-run] [--json]
      Compile stopbar.yaml into native hooks & deny rules across Claude Code, Cursor & Codex.

  stopbar doctor [--agent <name>] [--explain] [--strict] [--json]   (alias: prove)
      Independently verify that installed hooks across every coding agent actually block test payloads.

  stopbar trust [dir] [--approve] [--ci] [--json]
      Zero-execution static pre-open & CI review of repo hooks, MCPs, hidden Unicode rules & drift.

  stopbar run [--env .env] [--from op|doppler|infisical] -- <command> [args...]
      Run tests/commands with secrets loaded locally while masking stdout & stderr in real time.

  stopbar hook <check|install|uninstall|status>
      Install/run sub-30ms Claude Code, Cursor & Codex CLI hooks enforcing stopbar.yaml guardrails.

  stopbar daemon <install|uninstall|status>
      Manage user-level 15-minute automatic background sync (launchd / systemd --user).

  stopbar policy <show|init>
      Inspect effective merged policy or scaffold a starter stopbar.yaml.

  stopbar enroll -url <api_url> -token <org_token>
      Enroll this laptop into Stopbar Cloud (zero-knowledge posture sync).

  stopbar sync [--verify] [--probe] [--no-apply-kit] [--quiet]
      Pull org policy + Managed Team Kit and push zero-knowledge posture & hook telemetry.`)
}
