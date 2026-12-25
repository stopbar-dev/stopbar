package policy

import (
	"os"
	"path/filepath"
	"strings"
)

// MatchesBlockedPathInCommand inspects shell command arguments, globs, brace expansions,
// quoted/escaped paths, git ref:path specs, redirections, symlinks, and inline quoted path
// literals (e.g. `cat .env`, `cat .e""nv`, `cat \.env`, `cat .en[v]`, `cat .{env,foo}`,
// `cat<.env`, `git show HEAD:.env`, `python3 -c "open('.env.local')"`) while avoiding
// false positives on safe non-reading workflows (`stopbar run --env .env -- npm test`,
// `cp .env.example .env`, `echo '.env' >> .gitignore`, `ls .env`, `git commit -m '...'`,
// `git rm --cached .env`, `docker compose --env-file .env up`).
func (p Policy) MatchesBlockedPathInCommand(cmd string) (string, bool) {
	if strings.TrimSpace(cmd) == "" {
		return "", false
	}

	// Recursively inspect any $(...) or `...` command substitutions inside the command string.
	for _, sub := range extractCommandSubstitutions(cmd) {
		if base, hit := p.MatchesBlockedPathInCommand(sub); hit {
			return base, true
		}
	}

	segments := splitShellSegments(cmd)
	for _, seg := range segments {
		if base, hit := p.matchSegment(seg); hit {
			return base, true
		}
	}
	return "", false
}

// MatchesBlockedPathOrSymlink checks a single file path or glob pattern directly and,
// when the path exists on disk as a symlink, also checks its resolved target.
func (p Policy) MatchesBlockedPathOrSymlink(path string) bool {
	path = strings.TrimSpace(path)
	if path == "" {
		return false
	}
	if p.MatchesBlockedPath(path) || p.MatchesBlockedWildcard(path) {
		return true
	}
	if resolved, ok := resolveExistingSymlink(path); ok {
		if p.MatchesBlockedPath(resolved) {
			return true
		}
	}
	return false
}

// MatchesBlockedWildcard catches shell wildcard globs like `.env*`, `.env?`, `.en[v]`,
// `*id_rsa*`, or `*.pem` that would expand to blocked secret files at shell runtime.
func (p Policy) MatchesBlockedWildcard(tok string) bool {
	if !strings.ContainsAny(tok, "*?[") {
		return false
	}
	base := strings.ToLower(filepath.Base(tok))
	for _, allow := range p.AllowedPaths {
		if strings.EqualFold(base, allow) {
			return false
		}
	}
	samples := []string{
		".env",
		".env.local",
		".env.production",
		"secret.pem",
		"private.key",
		"id_rsa",
		"id_ed25519",
		"credentials",
		".netrc",
		".npmrc",
		".pypirc",
		"auth.json",
	}
	for _, s := range samples {
		if !p.MatchesBlockedPath(s) {
			continue
		}
		if ok, _ := filepath.Match(base, s); ok {
			// Guard against overly broad wildcards like `*` matching normal files (`README.md`)
			if okNormal, _ := filepath.Match(base, "readme.md"); okNormal {
				continue
			}
			if okGo, _ := filepath.Match(base, "main.go"); okGo {
				continue
			}
			return true
		}
	}
	return false
}

type shellWord struct {
	raw        string
	normalized string
	isInputRed bool // preceded by `<`
	isOutRed   bool // preceded by `>` or `>>`
}

func (p Policy) matchSegment(seg string) (string, bool) {
	words := tokenizeShellSegment(seg)
	if len(words) == 0 {
		return "", false
	}

	// Always check input redirections (`<.env`, `done<.env`, `0<.env`) regardless of command!
	for _, w := range words {
		if w.isInputRed {
			if base, hit := p.checkWordCandidates(w.normalized); hit {
				return base, true
			}
		}
	}

	// Collect positional command words (excluding redirection targets and leading VAR=val assignments).
	var cmdWords []shellWord
	started := false
	for _, w := range words {
		if w.isInputRed || w.isOutRed {
			continue
		}
		if !started && isEnvAssignment(w.normalized) {
			// Check the RHS of VAR=val only if it isn't a harmless prefix; e.g. FILE=.env
			if eq := strings.IndexByte(w.normalized, '='); eq > 0 && eq+1 < len(w.normalized) {
				if base, hit := p.checkWordCandidates(w.normalized[eq+1:]); hit {
					return base, true
				}
			}
			continue
		}
		started = true
		cmdWords = append(cmdWords, w)
	}
	if len(cmdWords) == 0 {
		return "", false
	}

	// Strip common wrapper prefixes (`command`, `sudo`, `nohup`, `time`)
	cmdIdx := 0
	for cmdIdx < len(cmdWords) {
		b := strings.ToLower(filepath.Base(cmdWords[cmdIdx].normalized))
		if b == "command" || b == "sudo" || b == "nohup" || b == "time" {
			cmdIdx++
			// Skip wrapper flags like `sudo -u root`
			for cmdIdx < len(cmdWords) && strings.HasPrefix(cmdWords[cmdIdx].normalized, "-") {
				cmdIdx++
			}
			continue
		}
		break
	}
	if cmdIdx >= len(cmdWords) {
		return "", false
	}

	cmdWords = cmdWords[cmdIdx:]
	bin := strings.ToLower(filepath.Base(cmdWords[0].normalized))
	args := cmdWords[1:]

	// 1. Safe self-recovery workflow: `stopbar run --env .env -- <child cmd>`
	// Exempt `--env <file>` before `--`, but STILL inspect the child command after `--`!
	if bin == "stopbar" && len(args) > 0 && args[0].normalized == "run" {
		sep := -1
		for i := 1; i < len(args); i++ {
			if args[i].normalized == "--" {
				sep = i
				break
			}
		}
		if sep >= 0 && sep+1 < len(args) {
			// Rebuild child command from raw tokens after `--` and inspect it recursively!
			var childRaw []string
			for _, cw := range args[sep+1:] {
				childRaw = append(childRaw, cw.raw)
			}
			return p.matchSegment(strings.Join(childRaw, " "))
		}
		return "", false
	}

	// 2. Commands that never output file contents to stdout (`echo`, `printf`, `ls`, `stat`, `test`, `[`, `touch`, `chmod`, `chown`, `wc`)
	// Note: input redirections (`<.env`) and `$(...)` substitutions were already checked above.
	switch bin {
	case "echo", "printf", "ls", "stat", "test", "[", "touch", "chmod", "chown":
		return "", false
	}

	// 3. `cp` and `mv`: destination file is overwritten, not read into chat!
	// Only check source arguments (all non-flag args except the last one when >= 2 positional args).
	if bin == "cp" || bin == "mv" {
		var positional []shellWord
		for _, a := range args {
			if strings.HasPrefix(a.normalized, "-") {
				continue
			}
			positional = append(positional, a)
		}
		limit := len(positional)
		if limit >= 2 {
			limit = limit - 1 // exclude destination
		}
		for i := 0; i < limit; i++ {
			if base, hit := p.checkWordCandidates(positional[i].normalized); hit {
				return base, true
			}
		}
		return "", false
	}

	// 4. `git` safe subcommands:
	// - `git commit -m 'ignore .env files'` -> skip commit message value
	// - `git rm --cached .env` / `git check-ignore .env` / `git status` -> metadata only
	if bin == "git" && len(args) > 0 {
		sub := strings.ToLower(args[0].normalized)
		if sub == "check-ignore" || sub == "status" {
			return "", false
		}
		if sub == "rm" {
			for _, a := range args[1:] {
				if a.normalized == "--cached" {
					return "", false
				}
			}
		}
		if sub == "commit" || sub == "tag" {
			skipNext := false
			for _, a := range args[1:] {
				if skipNext {
					skipNext = false
					continue
				}
				if a.normalized == "-m" || a.normalized == "--message" {
					skipNext = true
					continue
				}
				if strings.HasPrefix(a.normalized, "-m") || strings.HasPrefix(a.normalized, "--message=") {
					continue
				}
				if base, hit := p.checkWordCandidates(a.normalized); hit {
					return base, true
				}
			}
			return "", false
		}
	}

	// 5. `docker compose --env-file .env up` / `docker-compose --env-file .env up`
	if (bin == "docker" && len(args) > 0 && strings.ToLower(args[0].normalized) == "compose") || bin == "docker-compose" {
		skipNext := false
		for _, a := range args {
			if skipNext {
				skipNext = false
				continue
			}
			if a.normalized == "--env-file" {
				skipNext = true
				continue
			}
			if strings.HasPrefix(a.normalized, "--env-file=") {
				continue
			}
			if base, hit := p.checkWordCandidates(a.normalized); hit {
				return base, true
			}
		}
		return "", false
	}

	// 6. Standard command inspection across all arguments (plus inline quoted substrings for python/node/ruby -c).
	for _, a := range args {
		if base, hit := p.checkWordCandidates(a.normalized); hit {
			return base, true
		}
		// Inspect embedded string literals inside scripts like `python3 -c "open('.env.local')"`
		if strings.ContainsAny(a.normalized, "()'\"`:,; ") {
			for _, subTok := range extractEmbeddedLiterals(a.normalized) {
				if base, hit := p.checkWordCandidates(subTok); hit {
					return base, true
				}
			}
		}
	}

	return "", false
}

func (p Policy) checkWordCandidates(tok string) (string, bool) {
	tok = strings.TrimSpace(tok)
	if tok == "" || strings.Contains(tok, "://") {
		return "", false
	}
	// Strip flag prefixes like `--file=.env` or `-f=.env` while ignoring normal flags like `-la`
	if strings.HasPrefix(tok, "-") {
		if eq := strings.IndexByte(tok, '='); eq > 0 && eq+1 < len(tok) {
			tok = tok[eq+1:]
		} else {
			return "", false
		}
	} else if eq := strings.IndexByte(tok, '='); eq > 0 && eq+1 < len(tok) {
		tok = tok[eq+1:]
	}

	// Preserve glob character classes `[...]` and braces `{...}` during trim!
	tok = strings.Trim(tok, `"'(),;`)
	if tok == "" {
		return "", false
	}

	// Expand simple brace expressions like `.{env,foo}` -> `[".env", ".foo"]`
	expanded := expandSimpleBraces(tok)
	var candidates []string
	for _, ex := range expanded {
		candidates = append(candidates, ex)
		// Handle git ref:path syntax like `HEAD:.env`, `origin/main:api/.env.production`
		if colon := strings.IndexByte(ex, ':'); colon > 0 && colon+1 < len(ex) {
			candidates = append(candidates, ex[colon+1:])
		}
	}

	for _, cand := range candidates {
		if p.MatchesBlockedPathOrSymlink(cand) {
			return filepath.Base(cand), true
		}
	}
	return "", false
}

// resolveExistingSymlink resolves symlinks on existing files so `ln -s .env notes.txt && cat notes.txt`
// is detected cleanly without triggering on non-existent strings.
func resolveExistingSymlink(cand string) (string, bool) {
	if cand == "" || strings.ContainsAny(cand, "*?[") {
		return "", false
	}
	target := cand
	if strings.HasPrefix(target, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			target = filepath.Join(home, target[2:])
		}
	}
	info, err := os.Lstat(target)
	if err != nil {
		return "", false
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return "", false
	}
	resolved, err := filepath.EvalSymlinks(target)
	if err != nil || resolved == "" {
		return "", false
	}
	return resolved, true
}

func isEnvAssignment(w string) bool {
	eq := strings.IndexByte(w, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := w[i]
		isIdent := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
		if !isIdent {
			return false
		}
	}
	return true
}

// splitShellSegments splits a shell command on unquoted `;`, `&&`, `||`, `|`, and `\n`.
func splitShellSegments(cmd string) []string {
	var segs []string
	var cur strings.Builder
	var quote byte
	parenDepth := 0

	flush := func() {
		s := strings.TrimSpace(cur.String())
		if s != "" {
			segs = append(segs, s)
		}
		cur.Reset()
	}

	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if quote != 0 {
			cur.WriteByte(c)
			if c == '\\' && quote == '"' && i+1 < len(cmd) {
				i++
				cur.WriteByte(cmd[i])
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\\' && i+1 < len(cmd) {
			cur.WriteByte(c)
			i++
			cur.WriteByte(cmd[i])
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == '(' {
			parenDepth++
			cur.WriteByte(c)
			continue
		}
		if c == ')' && parenDepth > 0 {
			parenDepth--
			cur.WriteByte(c)
			continue
		}
		if parenDepth == 0 {
			if c == ';' || c == '\n' {
				flush()
				continue
			}
			if c == '|' {
				flush()
				if i+1 < len(cmd) && cmd[i+1] == '|' {
					i++
				}
				continue
			}
			if c == '&' && i+1 < len(cmd) && cmd[i+1] == '&' {
				flush()
				i++
				continue
			}
		}
		cur.WriteByte(c)
	}
	flush()
	return segs
}

// tokenizeShellSegment parses a single command segment into normalized shell words,
// properly unquoting `.e""nv` -> `.env`, unescaping `\.env` -> `.env`, and splitting
// attached redirections like `cat<.env`, `done<.env`, and `cat .env>/dev/stdout`.
func tokenizeShellSegment(seg string) []shellWord {
	var words []shellWord
	var rawBuf, normBuf strings.Builder
	var quote byte
	pendingIn := false
	pendingOut := false

	flush := func() {
		if rawBuf.Len() == 0 && normBuf.Len() == 0 {
			return
		}
		words = append(words, shellWord{
			raw:        rawBuf.String(),
			normalized: normBuf.String(),
			isInputRed: pendingIn,
			isOutRed:   pendingOut,
		})
		rawBuf.Reset()
		normBuf.Reset()
		pendingIn = false
		pendingOut = false
	}

	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if quote != 0 {
			rawBuf.WriteByte(c)
			if c == '\\' && quote == '"' && i+1 < len(seg) {
				i++
				rawBuf.WriteByte(seg[i])
				normBuf.WriteByte(seg[i])
				continue
			}
			if c == quote {
				quote = 0
				continue
			}
			normBuf.WriteByte(c)
			continue
		}

		if c == '\\' && i+1 < len(seg) {
			rawBuf.WriteByte(c)
			i++
			rawBuf.WriteByte(seg[i])
			normBuf.WriteByte(seg[i])
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			rawBuf.WriteByte(c)
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			flush()
			continue
		}
		if c == '<' || c == '>' {
			// Handle numeric fd prefix like `0<.env` or `2>/dev/null` by discarding pure-digit fd prefix
			if normBuf.Len() > 0 && isAllDigits(normBuf.String()) {
				rawBuf.Reset()
				normBuf.Reset()
			} else {
				flush()
			}
			if c == '<' {
				if i+1 < len(seg) && seg[i+1] == '<' {
					// `<<` heredoc or `<<<` herestring: skip operator
					i++
					if i+1 < len(seg) && seg[i+1] == '<' {
						i++
					}
					continue
				}
				pendingIn = true
			} else {
				if i+1 < len(seg) && seg[i+1] == '>' {
					i++
				}
				pendingOut = true
			}
			continue
		}
		rawBuf.WriteByte(c)
		normBuf.WriteByte(c)
	}
	flush()
	return words
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// expandSimpleBraces expands shell brace expressions like `.{env,foo}` -> `[".env", ".foo"]`
// (bounded to 16 expansions so pathological inputs never blow up memory).
func expandSimpleBraces(tok string) []string {
	open := strings.IndexByte(tok, '{')
	if open < 0 {
		return []string{tok}
	}
	closeIdx := strings.IndexByte(tok[open+1:], '}')
	if closeIdx < 0 {
		return []string{tok}
	}
	closeIdx += open + 1
	inner := tok[open+1 : closeIdx]
	if !strings.Contains(inner, ",") {
		return []string{tok}
	}
	prefix := tok[:open]
	suffix := tok[closeIdx+1:]
	parts := strings.Split(inner, ",")
	if len(parts) > 16 {
		parts = parts[:16]
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, prefix+p+suffix)
	}
	return out
}

func extractCommandSubstitutions(cmd string) []string {
	var subs []string
	// Extract $(...)
	for i := 0; i+1 < len(cmd); i++ {
		if cmd[i] == '$' && cmd[i+1] == '(' {
			depth := 1
			start := i + 2
			j := start
			for j < len(cmd) && depth > 0 {
				if cmd[j] == '(' {
					depth++
				} else if cmd[j] == ')' {
					depth--
				}
				j++
			}
			if depth == 0 && j-1 > start {
				subs = append(subs, cmd[start:j-1])
			}
			i = j - 1
		}
	}
	// Extract backticks `...`
	inTick := false
	start := 0
	for i := 0; i < len(cmd); i++ {
		if cmd[i] == '`' {
			if !inTick {
				inTick = true
				start = i + 1
			} else {
				inTick = false
				if i > start {
					subs = append(subs, cmd[start:i])
				}
			}
		}
	}
	return subs
}

func extractEmbeddedLiterals(s string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case ' ', '\t', '\n', '\r', '(', ')', '"', '\'', ',', ';', '`':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return out
}
