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

	"github.com/stopbar-dev/stopbar/internal/doctor"
	"github.com/stopbar-dev/stopbar/internal/policy"
	"github.com/stopbar-dev/stopbar/internal/runner"
	"github.com/stopbar-dev/stopbar/internal/trust"
)

func runApply(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	allHarnesses := fs.Bool("all", false, "Write configs for Claude Code, Cursor, and Codex even if not yet installed")
	dryRun := fs.Bool("dry-run", false, "Preview changes without modifying harness config files")
	asJSON := fs.Bool("json", false, "Output structured JSON")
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
	exe, err := os.Executable()
	if err != nil {
		exe = "stopbar"
	}

	changes, err := doctor.Apply(doctor.ApplyOptions{
		Home:    home,
		BinPath: exe,
		All:     *allHarnesses,
		DryRun:  *dryRun,
		Policy:  pol,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "apply failed: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(changes)
		return 0
	}

	if len(changes) == 0 {
		_, _ = fmt.Fprintln(stdout, "No supported coding agents detected (pass --all to initialize configs proactively).")
		return 0
	}
	header := "Applied Stopbar policy across installed harnesses:"
	if *dryRun {
		header = "Dry-run preview (no files modified):"
	}
	_, _ = fmt.Fprintln(stdout, header)
	for _, ch := range changes {
		_, _ = fmt.Fprintf(stdout, "  • %-12s %s -> %s\n", ch.Agent, ch.Action, shortHome(home, ch.ConfigPath))
		if ch.BackupPath != "" {
			_, _ = fmt.Fprintf(stdout, "                 backup saved -> %s\n", shortHome(home, ch.BackupPath))
		}
		if ch.Note != "" {
			_, _ = fmt.Fprintf(stdout, "                 note: %s\n", ch.Note)
		}
	}
	if !*dryRun {
		_, _ = fmt.Fprintln(stdout, "\nNext step: run `stopbar doctor` to verify every hook actively blocks test payloads.")
	}
	return 0
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	agentFilter := fs.String("agent", "", "Filter to a specific agent (claude, cursor, codex, gemini, opencode)")
	asJSON := fs.Bool("json", false, "Output structured JSON report")
	strict := fs.Bool("strict", false, "Exit 1 if any installed supported harness is unprotected or degraded")
	explain := fs.Bool("explain", false, "Show every individual probe pass/fail result")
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
	defer cancel()
	rep := doctor.Run(ctx, home, pol, *agentFilter)

	if rep.UnknownAgent != "" {
		_, _ = fmt.Fprintf(stderr, "error: unknown agent %q (supported filters: claude, cursor, codex, gemini, opencode)\n", rep.UnknownAgent)
		return 2
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		if *strict && !rep.AllHealthy {
			return 1
		}
		return 0
	}

	_, _ = fmt.Fprintf(stdout, "\nstopbar doctor — independent hook & policy verification (mode=%s, policy v%d)\n", rep.PolicyMode, rep.PolicyVersion)
	_, _ = fmt.Fprintf(stdout, "══════════════════════════════════════════════════════════════════════════════\n")
	_, _ = fmt.Fprintf(stdout, "  %-14s %-11s %-12s %s\n", "AGENT", "INSTALLED", "CONFIGURED", "VERIFICATION")
	_, _ = fmt.Fprintf(stdout, "  ────────────────────────────────────────────────────────────────────────────\n")

	actionsNeeded := 0
	for _, hr := range rep.Harnesses {
		inst := "No"
		if hr.Installed {
			inst = "Yes"
		}
		cfg := "-"
		if hr.Installed {
			if hr.Configured {
				cfg = "Yes"
			} else {
				cfg = "No"
			}
		}
		verdict := string(hr.Status)
		if hr.TotalProbes > 0 {
			verdict = fmt.Sprintf("%s (%d/%d probes passed)", hr.Status, hr.PassedProbes, hr.TotalProbes)
		} else if hr.Status == doctor.StatusUnsupported {
			verdict = "INVENTORY ONLY (no live hook adapter)"
		} else if hr.Status == doctor.StatusNotInstalled {
			verdict = "-"
		}
		_, _ = fmt.Fprintf(stdout, "  %-14s %-11s %-12s %s\n", hr.DisplayName, inst, cfg, verdict)

		if hr.Installed && (hr.Status == doctor.StatusUnprotected || hr.Status == doctor.StatusDegraded) {
			actionsNeeded++
		}
	}

	for _, hr := range rep.Harnesses {
		if !hr.Installed {
			continue
		}
		showDetails := *explain || hr.Status == doctor.StatusDegraded
		if showDetails && len(hr.Probes) > 0 {
			_, _ = fmt.Fprintf(stdout, "\n  [%s] probe results (%s)\n", hr.DisplayName, shortHome(home, hr.ConfigPath))
			for _, pr := range hr.Probes {
				mark := "PASS"
				if !pr.Passed {
					mark = "FAIL"
				}
				_, _ = fmt.Fprintf(stdout, "    [%s] %-48s %s\n", mark, pr.Label, pr.Actual)
				if !pr.Passed && pr.Detail != "" {
					_, _ = fmt.Fprintf(stdout, "           -> %s\n", pr.Detail)
				}
			}
		}
		if hr.ActionHint != "" && hr.Status != doctor.StatusVerified {
			_, _ = fmt.Fprintf(stdout, "\n  ! %s: %s\n", hr.DisplayName, hr.ActionHint)
		}
	}

	_, _ = fmt.Fprintln(stdout)
	if rep.InstalledCount == 0 {
		_, _ = fmt.Fprintln(stdout, "  No supported coding agents detected on this workstation (run `stopbar apply --all` to pre-configure).")
	} else if actionsNeeded == 0 {
		_, _ = fmt.Fprintln(stdout, "  All installed supported harnesses verified cleanly.")
	} else {
		_, _ = fmt.Fprintf(stdout, "  %d harness(es) need attention. Run `stopbar apply` then re-run `stopbar doctor`.\n", actionsNeeded)
	}
	_, _ = fmt.Fprintln(stdout)

	if *strict && !rep.AllHealthy {
		return 1
	}
	return 0
}

// reorderFlagsFirst allows users to write `stopbar trust . --ci` or `stopbar trust . --approve`
// in addition to Go's default `stopbar trust --ci .`.
func reorderFlagsFirst(args []string) []string {
	var flags, positional []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
		} else {
			positional = append(positional, a)
		}
	}
	return append(flags, positional...)
}

func runTrust(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trust", flag.ContinueOnError)
	fs.SetOutput(stderr)
	doApprove := fs.Bool("approve", false, "Save current file digests as your approved baseline outside the repo")
	ciMode := fs.Bool("ci", false, "Exit 2 on any CRITICAL/HIGH finding or unapproved config drift")
	asJSON := fs.Bool("json", false, "Output structured JSON report")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	repoDir := "."
	if fs.NArg() > 0 {
		repoDir = fs.Arg(0)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: cannot resolve home dir: %v\n", err)
		return 1
	}

	if *doApprove {
		base, basePath, err := trust.Approve(repoDir, home)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "trust approve failed: %v\n", err)
			return 1
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(base)
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "Approved %d agent config/instruction file(s) for %s\n", len(base.Digests), base.RepoPath)
		_, _ = fmt.Fprintf(stdout, "Baseline saved outside repo -> %s\n", shortHome(home, basePath))
		return 0
	}

	rep, err := trust.Inspect(repoDir, home)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "trust inspect failed: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		if *ciMode && (rep.Decision == "CRITICAL_RISK" || rep.Decision == "REVIEW_REQUIRED") {
			return 2
		}
		return 0
	}

	_, _ = fmt.Fprintf(stdout, "\nstopbar trust — static pre-open repository review (%s)\n", rep.RepoPath)
	_, _ = fmt.Fprintf(stdout, "══════════════════════════════════════════════════════════════════════════════\n")
	_, _ = fmt.Fprintf(stdout, "  Agent config & rule files : %d (%d executable)\n", len(rep.Files), rep.ExecutableCount)
	_, _ = fmt.Fprintf(stdout, "  Security findings         : %d\n", len(rep.Findings))
	if rep.HasBaseline {
		_, _ = fmt.Fprintf(stdout, "  Approval baseline         : PRESENT (%d drifted file(s))\n", len(rep.DriftFiles))
	} else {
		_, _ = fmt.Fprintf(stdout, "  Approval baseline         : NONE (run `stopbar trust %s --approve` after reviewing)\n", repoDir)
	}
	_, _ = fmt.Fprintf(stdout, "  Safety guarantee          : 0 commands executed · 0 MCP servers started · 0 network calls\n")
	_, _ = fmt.Fprintf(stdout, "  Decision                  : %s\n\n", strings.ReplaceAll(rep.Decision, "_", " "))

	if len(rep.Findings) > 0 {
		for _, f := range rep.Findings {
			_, _ = fmt.Fprintf(stdout, "  [%-8s] %s\n", f.Severity, f.Title)
			_, _ = fmt.Fprintf(stdout, "             file=%s  rule=%s\n", f.File, f.ID)
			_, _ = fmt.Fprintf(stdout, "             %s\n\n", f.Detail)
		}
	} else if len(rep.Files) == 0 {
		_, _ = fmt.Fprintln(stdout, "  No coding-agent configuration or instruction files found in this repository.")
	} else {
		_, _ = fmt.Fprintln(stdout, "  No suspicious hooks, API overrides, hidden Unicode, secrets, or config drift detected.")
	}

	if *ciMode && (rep.Decision == "CRITICAL_RISK" || rep.Decision == "REVIEW_REQUIRED") {
		return 2
	}
	return 0
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	if strings.TrimSpace(v) != "" {
		*m = append(*m, strings.TrimSpace(v))
	}
	return nil
}

func runExec(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// Split on `--` so child command flags are passed verbatim.
	var flagArgs, cmdArgs []string
	sepIdx := -1
	for i, a := range args {
		if a == "--" {
			sepIdx = i
			break
		}
	}
	if sepIdx >= 0 {
		flagArgs = args[:sepIdx]
		cmdArgs = args[sepIdx+1:]
	} else {
		flagArgs = args
	}

	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var envFiles multiFlag
	fs.Var(&envFiles, "env", "Load environment variables from .env file (repeatable)")
	fromProvider := fs.String("from", "", "Optional secret vault bridge: op | doppler | infisical")
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(cmdArgs) == 0 {
		cmdArgs = fs.Args()
	}
	if len(cmdArgs) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: stopbar run [--env .env] [--from op|doppler|infisical] -- <command> [args...]")
		return 2
	}

	res, err := runner.Run(context.Background(), runner.Options{
		EnvFiles: envFiles,
		From:     *fromProvider,
		Command:  cmdArgs,
		Stdin:    stdin,
		Stdout:   stdout,
		Stderr:   stderr,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "stopbar run failed: %v\n", err)
	}
	return res.ExitCode
}
