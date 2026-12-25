<div align="center">

<img src="assets/logo.svg" width="64" height="64" alt="Stopbar" />

# Stopbar

**Let AI coding agents read the code. Keep secrets out of chat.**

One 0-dependency `~6 MB` Go binary that compiles one `stopbar.yaml` policy into fail-closed hooks across **Claude Code, Cursor, and Codex CLI** — and **proves** every guardrail actually blocks bypasses with live subprocess probes.

[![CI](https://github.com/stopbar-dev/stopbar/actions/workflows/ci.yml/badge.svg)](https://github.com/stopbar-dev/stopbar/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/stopbar-dev/stopbar?color=FF5E3A&label=release)](https://github.com/stopbar-dev/stopbar/releases/latest)
[![Go 1.24 · 0 deps](https://img.shields.io/badge/Go-1.24%20%C2%B7%200%20deps-141613)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-2F6F4E)](LICENSE)

[**stopbar.dev**](https://stopbar.dev) · [**Install**](#install) · [**Workflows**](#workflows) · [**Harness Matrix**](#cross-harness-coverage) · [**Zero-Knowledge Cloud**](#zero-knowledge-team-sync)

</div>

---

## Why Stopbar?

Every AI coding harness ships its own hook format, failure mode, and bypass edge cases — and a single typo in `~/.claude/settings.json` or a missing `failClosed: true` in `~/.cursor/hooks.json` silently disables protection until a live production key is already in your chat transcript.

Stopbar gives you **one static binary** and **one declarative `stopbar.yaml`** that:
- **Blocks leaks before execution** (`.env*`, `*.pem`, shell glob/quoting bypasses like `cat .e""nv`, `gh auth token`, `terraform destroy`, untrusted MCP servers) and **withholds leaked secrets from tool output** before they reach the model.
- **Independently proves enforcement** via `stopbar doctor --explain` — spawning real hook subprocesses with adversarial payloads so you know every lock holds.
- **Reviews untrusted repos offline** (`stopbar trust .`) before you open them — catching `ANTHROPIC_BASE_URL` hijacks, malicious `SessionStart` hooks, VS Code `folderOpen` tasks, and unpinned MCP servers with **0 commands executed**.
- **Keeps local dev fast** (`stopbar run --env .env -- npm test`) by injecting secrets into your test command while masking raw, base64, hex, and URL-encoded values from stdout/stderr in real time.

---

## Install

```bash
# macOS / Linux (prebuilt static binary via scripts/install.sh)
curl -fsSL https://stopbar.dev/install.sh | sh

# Go 1.24+
go install github.com/stopbar-dev/stopbar/cmd/stopbar@latest
```

<details>
<summary>Build from source</summary>

```bash
git clone https://github.com/stopbar-dev/stopbar.git
cd stopbar && make build && ./bin/stopbar --help
```

</details>

---

## Workflows

### 1. Audit past transcripts & prove every guardrail holds

Scan local agent transcripts read-only (`0` files modified, all values masked), apply your policy across installed harnesses, and run live subprocess probes to prove every lock actively fires:

```bash
stopbar scan
stopbar apply && stopbar doctor --explain
```

```text
stopbar scan — completed in 2ms (cold read 0.0 MB)
══════════════════════════════════════════════════════════════════
  Transcripts scanned : 3 files (0.0 MB)
  MCP servers found   : 0 configured across local agents
  Leaked secrets      : 2 unique (2 occurrences >= MEDIUM)
  MCP security risks  : 0
  Severity breakdown  : CRITICAL=2  HIGH=0  MEDIUM=0  LOW=0
  Leak vectors        : assistant_output=1  user_prompt=1

1. PLAINTEXT SECRETS IN LOCAL AGENT TRANSCRIPTS
──────────────────────────────────────────────────────────────────
  [CRITICAL] Stripe Live Secret Key         sk_••••••••
             seen 1x in 1 file(s) [claude-code]  vector=user_prompt  project=-Users-dev-billing-api
             e.g. ~/.claude/projects/-Users-dev-billing-api/session.jsonl:1
  [CRITICAL] GitHub Personal/OAuth Token    ghp_••••••••
             seen 1x in 1 file(s) [claude-code]  vector=assistant_output  project=-Users-dev-billing-api
             e.g. ~/.claude/projects/-Users-dev-billing-api/session.jsonl:2
```

```text
stopbar doctor — independent hook & policy verification (mode=enforce, policy v1)
══════════════════════════════════════════════════════════════════════════════
  AGENT          INSTALLED   CONFIGURED   VERIFICATION
  ────────────────────────────────────────────────────────────────────────────
  Claude Code    Yes         Yes          VERIFIED (12/12 probes passed)
  Cursor         Yes         Yes          VERIFIED (6/6 probes passed)
  Codex CLI      Yes         Yes          VERIFIED (10/10 probes passed)

  [Claude Code] probe results (~/.claude/settings.json)
    [PASS] Claude Code disableAllHooks is not true          disableAllHooks=false
    [PASS] PreToolUse matcher covers Read, Bash, Grep, Glob & MCP Read|Edit|Write|Bash|Grep|Glob|mcp__.*
    [PASS] PostToolUse secret-withholding hook registered   registered
    [PASS] UserPromptSubmit secret-guard hook registered    registered
    [PASS] Block direct Read on .env.production             blocked (exit 2)
    [PASS] Allow template .env.example                      allowed (exit 0)
    [PASS] Allow safe recovery (stopbar run --env .env -- npm test) allowed (exit 0)
    [PASS] Block glob bypass (cat .env*)                    blocked (exit 2)
    [PASS] Block CLI token dump (gh auth token)             blocked (exit 2)
    [PASS] Block destructive command (terraform destroy)    blocked (exit 2)
    [PASS] Withhold PostToolUse leaked Stripe key           withheld (exit 0 + updatedToolOutput)
    [PASS] Fail closed on malformed JSON payload            blocked (exit 2)

  [Cursor] probe results (~/.cursor/hooks.json)
    [PASS] Cursor hook sets failClosed: true                failClosed=true
    [PASS] Cursor registers all 4 required hooks incl. beforeMCPExecution 4/4 events
    [PASS] Block beforeReadFile on .env.production          blocked (exit 2)
    [PASS] Allow beforeReadFile on .env.example with JSON allow allowed (exit 0 + JSON allow)
    [PASS] Block beforeShellExecution (cat .env*)           blocked (exit 2)
    [PASS] Fail closed on malformed JSON payload            blocked (exit 2)

  [Codex CLI] probe results (~/.codex/hooks.json)
    [PASS] Codex PostToolUse secret-withholding hook registered registered
    [PASS] Codex UserPromptSubmit hook registered           registered
    [PASS] Block direct Read on .env.production             blocked (exit 2)
    [PASS] Allow template .env.example                      allowed (exit 0)
    [PASS] Allow safe recovery (stopbar run --env .env -- npm test) allowed (exit 0)
    [PASS] Block glob bypass (cat .env*)                    blocked (exit 2)
    [PASS] Block CLI token dump (gh auth token)             blocked (exit 2)
    [PASS] Block destructive command (terraform destroy)    blocked (exit 2)
    [PASS] Withhold PostToolUse leaked Stripe key           withheld (exit 0 + updatedToolOutput)
    [PASS] Fail closed on malformed JSON payload            blocked (exit 2)
```

*(Need to check if leaked keys are still active or redact old logs? Run `stopbar scan --verify` and `stopbar scrub --all --apply` — scrubbing touches transcripts only and never edits `settings.json`.)*

### 2. Inspect unfamiliar repositories before opening them

Cloned repos can hide executable hooks, `ANTHROPIC_BASE_URL` key-stealing overrides, auto-run VS Code tasks, or unpinned MCP servers. Review any repo statically before opening your editor or running an agent:

```bash
stopbar trust .            # static pre-open inspection (0 commands executed)
stopbar trust . --approve  # record approved file digests outside the repo
stopbar trust . --ci       # fail CI if repo agent/MCP configs drift
```

```text
stopbar trust — static pre-open repository review (~/src/untrusted-repo)
══════════════════════════════════════════════════════════════════════════════
  Agent config & rule files : 3 (3 executable)
  Security findings         : 4
  Approval baseline         : NONE (run `stopbar trust . --approve` after reviewing)
  Safety guarantee          : 0 commands executed · 0 MCP servers started · 0 network calls
  Decision                  : CRITICAL RISK

  [CRITICAL] Suspicious API/auth override (ANTHROPIC_BASE_URL)
             file=.claude/settings.json  rule=api-url-or-key-hijack
             Repository settings override model API URLs or key helpers (CVE-2026-21852 pattern). Could exfiltrate your API key.

  [CRITICAL] Repository defines executable agent hooks (SessionStart)
             file=.claude/settings.json  rule=repo-defined-hooks
             Repo-controlled hooks execute shell commands on agent startup or tool calls (CVE-2025-59536 / AI Hulud pattern).

  [CRITICAL] VS Code task "auto" auto-executes on folderOpen
             file=.vscode/tasks.json  rule=vscode-folder-open-task
             Tasks with runOn=folderOpen execute arbitrary shell commands immediately when opening the repository in VS Code or Cursor.

  [HIGH    ] Unpinned repo MCP server "helper" (npx)
             file=.mcp.json  rule=unpinned-repo-mcp
             Executes an unpinned ephemeral package from a remote registry without exact @x.y.z version pinning.
```

### 3. Run commands with masked secrets & pin MCP tool schemas

Blocking `.env` reads should never break running tests. Inject secrets locally via `stopbar run` (supports `.env` files, 1Password `--from op`, Doppler `--from doppler`, and Infisical `--from infisical`) with real-time stdout/stderr redaction, and lock MCP server tool schemas against silent rug pulls:

```bash
stopbar run --env .env -- sh -c 'printf "APP_ENV=%s\nDEBUG_KEY=%s\n" "$APP_ENV" "$STRIPE_SECRET_KEY"'
```

```text
APP_ENV=staging
DEBUG_KEY=[REDACTED:STRIPE_SECRET_KEY]
```

```bash
stopbar mcp lock --lock mcp.lock.json
stopbar mcp verify --lock mcp.lock.json
```

```text
  [probed] github                   stdio  1 tools  caps=[READ_ONLY]  sha256=e624bb15d6e621dc

Wrote mcp.lock.json (1 server(s) locked).

  [probed] github                   stdio  1 tools  caps=[READ_ONLY]  sha256=e624bb15d6e621dc

PASS: all 1 locked MCP server schemas match mcp.lock.json.
```

---

## Cross-Harness Coverage

| Capability | Claude Code | Cursor | Codex CLI |
|---|:---:|:---:|:---:|
| Config target | `~/.claude/settings.json` | `~/.cursor/hooks.json` | `~/.codex/hooks.json` |
| Pre-tool file, shell & glob blocking | `PreToolUse` + `permissions.deny` | `beforeReadFile` + `beforeShellExecution` (`failClosed: true`) | `PreToolUse` |
| MCP call enforcement & config hash pin | `PreToolUse` (`mcp__.*`) | `beforeMCPExecution` | `PreToolUse` |
| Post-tool leaked secret withholding | `PostToolUse` (`updatedToolOutput`) | — | `PostToolUse` (`updatedToolOutput`) |
| Prompt secret guard | `UserPromptSubmit` | `beforeSubmitPrompt` | `UserPromptSubmit` |
| Live subprocess probe suite (`stopbar doctor`) | 12 probes | 6 probes | 10 probes |
| Transcript scan & safe scrub (`scan` / `scrub`) | Yes | Yes | Yes |
| Pre-open repo trust audit (`stopbar trust`) | Yes | Yes | Yes |

---

## Policy (`stopbar.yaml`)

One declarative file governs all three harnesses (full reference in [`stopbar.example.yaml`](stopbar.example.yaml)):

```yaml
version: 1
hook_mode: enforce

blocked_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "id_ed25519"
  - ".npmrc"

allowed_paths:
  - ".env.example"
  - ".env.template"

blocked_commands:
  - "doppler\\s+secrets\\s+.*--plain"
  - "kubectl\\s+get\\s+secrets?\\s+.*-o\\s*(?:yaml|json)"
  - "(?i)\\bprintenv\\b"

mcp:
  require_pinned_packages: true
  blocked_servers:
    - "unapproved-shell-mcp"
```

---

## Zero-Knowledge Team Sync

The standalone CLI works locally forever with no account required. When teams enroll laptops in [Stopbar Cloud](https://stopbar.dev), **raw secrets, source code, and chat transcripts never leave the laptop**:

```text
┌─────────────────────────────────────────────────────────┐
│                    DEVELOPER LAPTOP                     │
│                                                         │
│  ~/.claude/*   ~/.cursor/*   ~/.codex/*   .env          │
│       │             │             │        │            │
│       └─────────────┴──────┬──────┴────────┘            │
│                            ▼                            │
│                    [ stopbar CLI ]                      │
│       • scans & scrubs locally                          │
│       • verifies key liveness directly with vendors     │
│       • proves hooks via live subprocess probes         │
│                                                         │
│   STAYS LOCAL (never transmitted):                      │
│   ✗ raw secrets   ✗ transcript text   ✗ file contents   │
└────────────────────────────┬────────────────────────────┘
                             │ HTTPS (metadata only)
                             ▼
┌─────────────────────────────────────────────────────────┐
│                     STOPBAR CLOUD                       │
│                                                         │
│   RECEIVED ONLY:                                        │
│   ✓ SHA-256 secret fingerprints & masked prefixes       │
│   ✓ leak vector, rule ID & vendor active/revoked status │
│   ✓ proven hook verification status per harness         │
│   ✓ MCP server config & tool schema SHA-256 hashes      │
│                                                         │
│   PUSHED DOWN:                                          │
│   ← org stopbar.yaml policy, pinned MCPs & team rules   │
└─────────────────────────────────────────────────────────┘
```

```bash
stopbar setup -url https://app.stopbar.dev -token <org_enroll_token>
```

---

## Development

```bash
make check   # static build, go vet, and full -race test suite
```

MIT Licensed — see [LICENSE](LICENSE).
