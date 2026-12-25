package runner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"

	"github.com/stopbar-dev/stopbar/internal/secrets"
)

type Options struct {
	EnvFiles []string // .env files to inject into child process
	From     string   // optional vault bridge: op | doppler | infisical
	Command  []string // child command + args
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
}

type Result struct {
	ExitCode      int
	RedactedCount int
}

// Run executes opts.Command with credentials loaded from opts.EnvFiles (or an external vault
// wrapper via --from op|doppler|infisical) and streams stdout/stderr through a real-time
// secret masker so raw values, base64/URL/hex-encoded variants, and detected API keys never
// appear in agent-readable output or session transcripts.
func Run(ctx context.Context, opts Options) (Result, error) {
	if len(opts.Command) == 0 {
		return Result{ExitCode: 2}, errors.New("missing command after --")
	}

	envMap := make(map[string]string)
	var secretReplacements []secretPair

	for _, envPath := range opts.EnvFiles {
		parsed, err := ParseEnvFile(envPath)
		if err != nil {
			return Result{ExitCode: 1}, fmt.Errorf("load %s: %w", envPath, err)
		}
		for k, v := range parsed {
			envMap[k] = v
			if shouldMaskEnvVar(k, v) {
				placeholder := "[REDACTED:" + k + "]"
				secretReplacements = append(secretReplacements, secretPair{raw: v, placeholder: placeholder})
				for _, enc := range []string{
					base64.StdEncoding.EncodeToString([]byte(v)),
					base64.RawStdEncoding.EncodeToString([]byte(v)),
					base64.URLEncoding.EncodeToString([]byte(v)),
					base64.RawURLEncoding.EncodeToString([]byte(v)),
					url.QueryEscape(v),
					hex.EncodeToString([]byte(v)),
				} {
					if len(enc) >= 8 && enc != v {
						secretReplacements = append(secretReplacements, secretPair{raw: enc, placeholder: placeholder})
					}
				}
			}
		}
	}

	// Longest secrets first so substrings never leave fragments behind.
	sort.Slice(secretReplacements, func(i, j int) bool {
		return len(secretReplacements[i].raw) > len(secretReplacements[j].raw)
	})

	execBin, execArgs, err := resolveCommand(opts.From, opts.Command)
	if err != nil {
		return Result{ExitCode: 2}, err
	}

	cmd := exec.CommandContext(ctx, execBin, execArgs...)
	cmd.Stdin = opts.Stdin
	cmd.Env = mergeDeduplicatedEnv(os.Environ(), envMap)

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return Result{ExitCode: 1}, err
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return Result{ExitCode: 1}, err
	}

	if err := cmd.Start(); err != nil {
		code := 1
		if errors.Is(err, exec.ErrNotFound) {
			code = 127
		}
		return Result{ExitCode: code}, fmt.Errorf("start %s: %w", execBin, err)
	}

	var mu sync.Mutex
	totalRedacted := 0
	var wg sync.WaitGroup
	wg.Add(2)

	copyMasked := func(src io.Reader, dst io.Writer) {
		defer wg.Done()
		if dst == nil {
			_, _ = io.Copy(io.Discard, src)
			return
		}
		n := streamAndMask(src, dst, secretReplacements)
		mu.Lock()
		totalRedacted += n
		mu.Unlock()
	}

	go copyMasked(stdoutPipe, opts.Stdout)
	go copyMasked(stderrPipe, opts.Stderr)

	wg.Wait()
	waitErr := cmd.Wait()

	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			return Result{ExitCode: 1, RedactedCount: totalRedacted}, waitErr
		}
	}
	return Result{ExitCode: exitCode, RedactedCount: totalRedacted}, nil
}

func mergeDeduplicatedEnv(base []string, overrides map[string]string) []string {
	if len(overrides) == 0 {
		return base
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		eq := strings.IndexByte(kv, '=')
		if eq > 0 {
			if _, overridden := overrides[kv[:eq]]; overridden {
				continue
			}
		}
		out = append(out, kv)
	}
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+overrides[k])
	}
	return out
}

type secretPair struct {
	raw         string
	placeholder string
}

func streamAndMask(src io.Reader, dst io.Writer, pairs []secretPair) int {
	reader := bufio.NewReaderSize(src, 64*1024)
	redacted := 0
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			masked, n := maskLine(string(line), pairs)
			redacted += n
			_, _ = io.WriteString(dst, masked)
		}
		if err != nil {
			break
		}
	}
	return redacted
}

func maskLine(line string, pairs []secretPair) (string, int) {
	count := 0
	out := line
	for _, p := range pairs {
		if p.raw != "" && strings.Contains(out, p.raw) {
			count += strings.Count(out, p.raw)
			out = strings.ReplaceAll(out, p.raw, p.placeholder)
		}
	}
	// Also run built-in secret detectors so credentials injected by external vaults (--from op/doppler/infisical)
	// or already present in child process output are scrubbed even when not loaded from --env.
	if len(secrets.ScanBytes([]byte(out))) > 0 {
		clean, n := secrets.RedactText(out, false)
		out = clean
		count += n
	}
	return out, count
}

func shouldMaskEnvVar(key, val string) bool {
	if len(val) < 6 {
		return false
	}
	if len(secrets.ScanBytes([]byte(val))) > 0 {
		return true
	}
	upper := strings.ToUpper(key)
	for _, marker := range []string{
		"SECRET", "TOKEN", "KEY", "PASS", "PWD", "AUTH", "CRED",
		"PRIVATE", "SIGNING", "DATABASE_URL", "REDIS_URL", "DSN",
		"WEBHOOK", "JWT", "COOKIE", "CERT", "CLIENT_SECRET",
		"URI", "CONNECTION", "OAUTH", "BEARER", "SESSION",
	} {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return false
}

func resolveCommand(from string, command []string) (string, []string, error) {
	switch strings.ToLower(strings.TrimSpace(from)) {
	case "":
		return command[0], command[1:], nil
	case "op", "1password":
		return "op", append([]string{"run", "--"}, command...), nil
	case "doppler":
		return "doppler", append([]string{"run", "--"}, command...), nil
	case "infisical":
		return "infisical", append([]string{"run", "--"}, command...), nil
	default:
		return "", nil, fmt.Errorf("unsupported --from provider %q (use op, doppler, or infisical)", from)
	}
}

// ParseEnvFile parses a standard KEY=VALUE .env file without executing shell syntax.
func ParseEnvFile(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:eq])
		v := strings.TrimSpace(line[eq+1:])
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		} else {
			v = stripUnquotedEnvComment(v)
		}
		if k != "" {
			out[k] = v
		}
	}
	return out, sc.Err()
}

func stripUnquotedEnvComment(v string) string {
	for i := 0; i < len(v); i++ {
		if v[i] == '#' && (i == 0 || v[i-1] == ' ' || v[i-1] == '\t') {
			return strings.TrimSpace(v[:i])
		}
	}
	return v
}
