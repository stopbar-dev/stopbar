# stopbar

**Local secret-leak shield, pre-open repo trust gate, and cross-harness guardrail verifier for AI coding agents.**

Zero-dependency Go static binary (`~6 MB`) that enforces one declarative `stopbar.yaml` policy across **Claude Code, Cursor, and Codex CLI**, proves enforcement with live subprocess probes, reviews untrusted repositories before you open them, runs commands with masked secrets, scans >1 GB/sec across local transcripts, and locks MCP server tool schemas against silent rug pulls.

## Install

```bash
# Go 1.24+
go install github.com/stopbar-dev/stopbar/cmd/stopbar@latest

# Or build from source
git clone https://github.com/stopbar-dev/stopbar.git
cd stopbar && make build && ./bin/stopbar --help
```

## 60-Second Quickstart

```bash
# 1. Scan local agent transcripts & MCP configs (read-only, all values masked)
stopbar scan

# 2. Apply policy hooks & native deny rules across Claude Code, Cursor & Codex CLI
stopbar apply

# 3. Independently prove every installed harness actively blocks test payloads
stopbar doctor --explain    # alias: stopbar prove

# 4. Static pre-open & CI security review of any repository (0 commands executed)
stopbar trust .
stopbar trust . --approve
stopbar trust . --ci

# 5. Run tests or commands with .env secrets loaded locally & masked in real time
stopbar run --env .env -- npm test

# 6. Check which leaked transcript keys are live and redact transcripts in place
stopbar scan --verify
stopbar scrub --all         # dry-run preview (never modifies settings.json)
stopbar scrub --all --apply

# 7. Lock live MCP server tool schemas against silent prompt-injection rug pulls
stopbar mcp lock --lock mcp.lock.json
stopbar mcp verify --lock mcp.lock.json
```

## Team Sync (Zero-Knowledge)

When enrolled in Stopbar Cloud, **raw secrets and transcripts never leave the laptop**. Only SHA-256 fingerprints, masked prefixes, verification status, leak vectors, proven hook status, and MCP config/schema hashes are synced:

```bash
stopbar setup -url https://app.stopbar.dev -token <org_enroll_token>
```

## Development

```bash
make build && make check   # go vet, -race tests, static build
```
