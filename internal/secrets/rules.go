package secrets

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/stopbar-dev/stopbar/internal/prefilter"
)

type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
)

type Rule struct {
	ID          string
	Name        string
	Severity    Severity
	Anchors     []string
	Pattern     *regexp.Regexp
	MinEntropy  float64
	SubmatchIdx int // 0 = full match, >0 = capture group containing secret
	LookBack    int // bytes before anchor to include in regex window
	LookAhead   int // bytes after anchor to include in regex window
	Validator   func(raw string) (ok bool, overrideSev Severity, overrideID, overrideName string)
}

type Match struct {
	RuleID      string   `json:"rule_id"`
	RuleName    string   `json:"rule_name"`
	Severity    Severity `json:"severity"`
	Masked      string   `json:"masked"`
	Fingerprint string   `json:"fingerprint"`
	Start       int      `json:"-"`
	End         int      `json:"-"`
	Raw         string   `json:"-"`
}

var (
	defaultRules  []Rule
	exactAC       *prefilter.Automaton
	assignRules   []Rule
	assignFoldAC  *prefilter.Automaton
	base64BlobSig = []byte("data:image/")
)

func init() {
	defaultRules = []Rule{
		{
			ID:        "anthropic-api-key",
			Name:      "Anthropic API Key",
			Severity:  SeverityCritical,
			Anchors:   []string{"sk-ant-api03-", "sk-ant-admin01-"},
			Pattern:   regexp.MustCompile(`sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{32,120}`),
			LookAhead: 150,
		},
		{
			ID:        "openai-api-key",
			Name:      "OpenAI API Key",
			Severity:  SeverityCritical,
			Anchors:   []string{"sk-proj-", "sk-svcacct-", "sk-admin-"},
			Pattern:   regexp.MustCompile(`sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{32,180}`),
			LookAhead: 200,
		},
		{
			ID:        "openai-legacy-key",
			Name:      "OpenAI Legacy API Key",
			Severity:  SeverityCritical,
			Anchors:   []string{"T3BlbkFJ"},
			Pattern:   regexp.MustCompile(`sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}`),
			LookBack:  28,
			LookAhead: 32,
		},
		{
			ID:        "stripe-live-key",
			Name:      "Stripe Live Secret Key",
			Severity:  SeverityCritical,
			Anchors:   []string{"sk_live_", "rk_live_"},
			Pattern:   regexp.MustCompile(`(?:sk|rk)_live_[A-Za-z0-9]{20,108}`),
			LookAhead: 120,
		},
		{
			ID:        "stripe-test-key",
			Name:      "Stripe Test Secret Key",
			Severity:  SeverityMedium,
			Anchors:   []string{"sk_test_", "rk_test_"},
			Pattern:   regexp.MustCompile(`(?:sk|rk)_test_[A-Za-z0-9]{20,108}`),
			LookAhead: 120,
		},
		{
			ID:        "stripe-webhook-secret",
			Name:      "Stripe Webhook Signing Secret",
			Severity:  SeverityHigh,
			Anchors:   []string{"whsec_"},
			Pattern:   regexp.MustCompile(`whsec_[A-Za-z0-9]{24,80}`),
			LookAhead: 96,
		},
		{
			ID:        "aws-access-key",
			Name:      "AWS Access Key ID",
			Severity:  SeverityCritical,
			Anchors:   []string{"AKIA", "ASIA"},
			Pattern:   regexp.MustCompile(`(?:^|[^A-Za-z0-9_]|\\n|\\t)((?:AKIA|ASIA)[0-9A-Z]{16})\b`),
			SubmatchIdx: 1,
			LookBack:  4,
			LookAhead: 24,
		},
		{
			ID:        "github-token",
			Name:      "GitHub Personal/OAuth Token",
			Severity:  SeverityCritical,
			Anchors:   []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
			Pattern:   regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b`),
			LookBack:  2,
			LookAhead: 96,
		},
		{
			ID:        "github-pat",
			Name:      "GitHub Fine-Grained PAT",
			Severity:  SeverityCritical,
			Anchors:   []string{"github_pat_"},
			Pattern:   regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b`),
			LookBack:  2,
			LookAhead: 100,
		},
		{
			ID:        "google-api-key",
			Name:      "Google / Gemini API Key",
			Severity:  SeverityHigh,
			Anchors:   []string{"AIzaSy"},
			Pattern:   regexp.MustCompile(`\bAIzaSy[0-9A-Za-z_-]{33}\b`),
			LookBack:  2,
			LookAhead: 44,
		},
		{
			ID:        "slack-token",
			Name:      "Slack Bot/User Token",
			Severity:  SeverityCritical,
			Anchors:   []string{"xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"},
			Pattern:   regexp.MustCompile(`\bxox(?:b|p|a|r|s)-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,}\b`),
			LookBack:  2,
			LookAhead: 96,
		},
		{
			ID:        "slack-webhook",
			Name:      "Slack Incoming Webhook URL",
			Severity:  SeverityHigh,
			Anchors:   []string{"hooks.slack.com/services/"},
			Pattern:   regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}`),
			LookBack:  10,
			LookAhead: 96,
		},
		{
			ID:        "resend-api-key",
			Name:      "Resend API Key",
			Severity:  SeverityHigh,
			Anchors:   []string{"re_"},
			Pattern:   regexp.MustCompile(`\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}\b`),
			LookBack:  2,
			LookAhead: 64,
		},
		{
			ID:        "doppler-token",
			Name:      "Doppler Service/Personal Token",
			Severity:  SeverityCritical,
			Anchors:   []string{"dp.st.", "dp.pt.", "dp.ct.", "dp.sa."},
			Pattern:   regexp.MustCompile(`\bdp\.(?:st|pt|ct|sa)\.[A-Za-z0-9._-]{30,}\b`),
			LookBack:  2,
			LookAhead: 120,
		},
		{
			ID:        "supabase-pat",
			Name:      "Supabase Access Token",
			Severity:  SeverityCritical,
			Anchors:   []string{"sbp_"},
			Pattern:   regexp.MustCompile(`\bsbp_[a-f0-9]{40}\b`),
			LookBack:  2,
			LookAhead: 52,
		},
		{
			ID:        "linear-api-key",
			Name:      "Linear API Key",
			Severity:  SeverityHigh,
			Anchors:   []string{"lin_api_"},
			Pattern:   regexp.MustCompile(`\blin_api_[A-Za-z0-9]{36,}\b`),
			LookBack:  2,
			LookAhead: 64,
		},
		{
			ID:        "huggingface-token",
			Name:      "Hugging Face Token",
			Severity:  SeverityHigh,
			Anchors:   []string{"hf_"},
			Pattern:   regexp.MustCompile(`\bhf_[A-Za-z0-9]{30,}\b`),
			LookBack:  2,
			LookAhead: 64,
		},
		{
			ID:        "npm-token",
			Name:      "npm Access Token",
			Severity:  SeverityCritical,
			Anchors:   []string{"npm_"},
			Pattern:   regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`),
			LookBack:  2,
			LookAhead: 48,
		},
		{
			ID:        "pypi-token",
			Name:      "PyPI API Token",
			Severity:  SeverityCritical,
			Anchors:   []string{"pypi-AgEIcHlwaS5vcmc"},
			Pattern:   regexp.MustCompile(`\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}\b`),
			LookBack:  2,
			LookAhead: 220,
		},
		{
			ID:        "private-key-header",
			Name:      "Private Key Block",
			Severity:  SeverityCritical,
			Anchors:   []string{"PRIVATE KEY-----"},
			Pattern:   regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
			LookBack:  28,
			LookAhead: 24,
		},
		{
			ID:        "db-connection-uri",
			Name:      "Database URL with Password",
			Severity:  SeverityCritical,
			Anchors:   []string{"postgres://", "postgresql://", "mysql://", "mongodb://", "mongodb+srv://", "redis://", "rediss://"},
			Pattern:   regexp.MustCompile(`(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[A-Za-z0-9._%-]+:[^@\s"'\\` + "`" + `<>]{4,120}@[A-Za-z0-9._-]+(?::\d+)?(?:/[^\s"'\\` + "`" + `<>]*)?`),
			LookAhead: 260,
			Validator: validateDBURI,
		},
		{
			ID:          "bearer-jwt",
			Name:        "Bearer JWT Token",
			Severity:    SeverityHigh,
			Anchors:     []string{"Bearer eyJ", "bearer eyJ"},
			Pattern:     regexp.MustCompile(`(?i)Bearer\s+(eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{16,})`),
			SubmatchIdx: 1,
			MinEntropy:  3.6,
			LookAhead:   600,
			Validator:   validateJWT,
		},
	}

	// Build exact Aho-Corasick prefilter for vendor-prefixed secrets
	var pats []string
	var ids []int
	for idx, r := range defaultRules {
		for _, a := range r.Anchors {
			pats = append(pats, a)
			ids = append(ids, idx)
		}
	}
	exactAC = prefilter.Compile(pats, ids, false)

	// Context-gated unprefixed credential assignment detector (case-insensitive anchors)
	assignRules = []Rule{
		{
			ID:       "unprefixed-secret-assignment",
			Name:     "Unprefixed Credential Assignment",
			Severity: SeverityHigh,
			Anchors: []string{
				"aws_secret_access_key",
				"database_password",
				"db_password",
				"postgres_password",
				"jwt_secret",
				"session_secret",
				"signing_secret",
				"webhook_secret",
				"encryption_key",
				"client_secret",
			},
			Pattern:     regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_]|\\n|\\r|\\t)(?:aws_secret_access_key|database_password|db_password|postgres_password|jwt_secret|session_secret|signing_secret|webhook_secret|encryption_key|client_secret)[ \t]*(?:=|:)[ \t]*\\?["']?([A-Za-z0-9+/=._-]{16,96})\\?["']?`),
			SubmatchIdx: 1,
			MinEntropy:  3.55,
			LookBack:    4,
			LookAhead:   140,
			Validator:   validateUnprefixedSecret,
		},
	}
	var apats []string
	var aids []int
	for idx, r := range assignRules {
		for _, a := range r.Anchors {
			apats = append(apats, a)
			aids = append(aids, idx)
		}
	}
	assignFoldAC = prefilter.Compile(apats, aids, true)
}

var placeholderTokens = []string{
	"example", "placeholder", "changeme", "your_", "your-", "dummy",
	"fake", "redact", "xxxx", "00000000", "11111111", "12345678",
	"abcdef", "test_secret", "test-secret", "local-dev", "example_dev",
	"supersecret", "mysecret", "notasecret", "password123", "secret123",
	"replace_", "replace-", "wjalrxutnfemi",
}

// ScanBytes scans a byte slice using single-pass Aho-Corasick prefiltering and windowed regex validation.
func ScanBytes(data []byte) []Match {
	if len(data) < 12 {
		return nil
	}
	// Fast skip for massive base64 image blobs with zero secret anchors
	if len(data) > 65536 && bytes.Contains(data[:min(4096, len(data))], base64BlobSig) {
		return nil
	}

	var out []Match
	seenSpans := make(map[[2]int]bool)

	runWindow := func(rule Rule, hit prefilter.Hit) {
		winStart := hit.Pos - rule.LookBack
		if winStart < 0 {
			winStart = 0
		}
		winEnd := hit.Pos + hit.Len + rule.LookAhead
		if winEnd > len(data) {
			winEnd = len(data)
		}
		window := data[winStart:winEnd]
		locs := rule.Pattern.FindAllSubmatchIndex(window, -1)
		for _, loc := range locs {
			idx := rule.SubmatchIdx * 2
			if idx+1 >= len(loc) || loc[idx] < 0 {
				continue
			}
			absStart := winStart + loc[idx]
			absEnd := winStart + loc[idx+1]
			// Trim trailing JSON escape artifacts (e.g. \n, \", \\)
			raw := trimJSONEscapeTail(string(data[absStart:absEnd]))
			absEnd = absStart + len(raw)
			if len(raw) < 10 {
				continue
			}

			span := [2]int{absStart, absEnd}
			if seenSpans[span] {
				continue
			}
			if isLikelyPlaceholder(raw) {
				continue
			}
			if rule.MinEntropy > 0 && shannonEntropy(raw) < rule.MinEntropy {
				continue
			}

			sev := rule.Severity
			ruleID := rule.ID
			ruleName := rule.Name
			if rule.Validator != nil {
				ok, oSev, oID, oName := rule.Validator(raw)
				if !ok {
					continue
				}
				if oSev != "" {
					sev = oSev
				}
				if oID != "" {
					ruleID = oID
				}
				if oName != "" {
					ruleName = oName
				}
			}

			seenSpans[span] = true
			out = append(out, Match{
				RuleID:      ruleID,
				RuleName:    ruleName,
				Severity:    sev,
				Masked:      Mask(raw),
				Fingerprint: Fingerprint(raw),
				Start:       absStart,
				End:         absEnd,
				Raw:         raw,
			})
		}
	}

	exactAC.FindAll(data, func(hit prefilter.Hit) bool {
		runWindow(defaultRules[hit.PatternID], hit)
		return true
	})

	assignFoldAC.FindAll(data, func(hit prefilter.Hit) bool {
		runWindow(assignRules[hit.PatternID], hit)
		return true
	})

	return out
}

// ScanText is a convenience wrapper around ScanBytes.
func ScanText(text string) []Match {
	return ScanBytes([]byte(text))
}

type CustomRule struct {
	ID       string
	Name     string
	Severity Severity
	Pattern  *regexp.Regexp
}

// CompileCustomRule compiles a user/org-defined detector pattern safely.
func CompileCustomRule(id, name, sev, pattern string) (CustomRule, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return CustomRule{}, err
	}
	s := SeverityHigh
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		s = SeverityCritical
	case "MEDIUM":
		s = SeverityMedium
	case "LOW":
		s = SeverityLow
	}
	return CustomRule{ID: id, Name: name, Severity: s, Pattern: re}, nil
}

// ScanBytesWithCustom runs the fast Aho-Corasick built-in rules plus any org-defined custom detectors.
func ScanBytesWithCustom(data []byte, custom []CustomRule) []Match {
	out := ScanBytes(data)
	if len(custom) == 0 || len(data) < 8 {
		return out
	}
	for _, cr := range custom {
		if cr.Pattern == nil {
			continue
		}
		locs := cr.Pattern.FindAllIndex(data, -1)
		for _, loc := range locs {
			raw := trimJSONEscapeTail(string(data[loc[0]:loc[1]]))
			if len(raw) < 8 || isLikelyPlaceholder(raw) {
				continue
			}
			out = append(out, Match{
				RuleID:      cr.ID,
				RuleName:    cr.Name,
				Severity:    cr.Severity,
				Masked:      Mask(raw),
				Fingerprint: Fingerprint(raw),
				Start:       loc[0],
				End:         loc[0] + len(raw),
				Raw:         raw,
			})
		}
	}
	return out
}

// RedactText replaces matched secrets with JSON-safe redaction markers without breaking JSONL structure.
func RedactText(text string, includeLow bool) (string, int) {
	matches := ScanText(text)
	if len(matches) == 0 {
		return text, 0
	}
	var filtered []Match
	for _, m := range matches {
		if !includeLow && m.Severity == SeverityLow {
			continue
		}
		filtered = append(filtered, m)
	}
	if len(filtered) == 0 {
		return text, 0
	}
	for i := 1; i < len(filtered); i++ {
		for j := i; j > 0 && filtered[j].Start > filtered[j-1].Start; j-- {
			filtered[j], filtered[j-1] = filtered[j-1], filtered[j]
		}
	}

	b := []byte(text)
	lastStart := len(b) + 1
	replaced := 0
	for _, m := range filtered {
		if m.End > lastStart {
			continue
		}
		placeholder := "[REDACTED:" + m.RuleID + ":" + m.Fingerprint[:8] + "]"
		next := make([]byte, 0, len(b)-(m.End-m.Start)+len(placeholder))
		next = append(next, b[:m.Start]...)
		next = append(next, placeholder...)
		next = append(next, b[m.End:]...)
		b = next
		lastStart = m.Start
		replaced++
	}
	return string(b), replaced
}

func validateDBURI(raw string) (bool, Severity, string, string) {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return false, "", "", ""
	}
	pass, hasPass := u.User.Password()
	if !hasPass || len(pass) < 4 || isLikelyPlaceholder(pass) {
		return false, "", "", ""
	}
	// Ignore template variables like ${DB_PASS} or $PASSWORD
	if strings.HasPrefix(pass, "$") || strings.HasPrefix(pass, "{") || strings.Contains(pass, "{{") {
		return false, "", "", ""
	}
	if isLocalOrInternalHost(u.Hostname()) {
		return true, SeverityLow, "db-connection-uri-local", "Local/Docker Database URL with Password"
	}
	return true, SeverityCritical, "db-connection-uri", "Remote Database URL with Password"
}

func validateJWT(raw string) (bool, Severity, string, string) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return false, "", "", ""
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false, "", "", ""
	}
	var hdr map[string]any
	if json.Unmarshal(hdrBytes, &hdr) != nil {
		return false, "", "", ""
	}
	if _, ok := hdr["alg"]; !ok {
		return false, "", "", ""
	}
	return true, SeverityHigh, "bearer-jwt", "Bearer JWT Token"
}

func validateUnprefixedSecret(raw string) (bool, Severity, string, string) {
	// Reject file paths, URLs, env var templates, or pure lowercase prose identifiers
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, "../") ||
		strings.HasPrefix(raw, "$") || strings.HasPrefix(raw, "http") || strings.HasPrefix(raw, "env.") {
		return false, "", "", ""
	}
	lower := strings.ToLower(raw)
	for _, ext := range []string{".go", ".ts", ".tsx", ".js", ".py", ".json", ".yaml", ".yml", ".env", ".md", ".txt", ".sql"} {
		if strings.HasSuffix(lower, ext) {
			return false, "", "", ""
		}
	}
	// Require at least 2 distinct character classes (digits + letters, or upper + lower)
	var hasLower, hasUpper, hasDigit bool
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= '0' && c <= '9':
			hasDigit = true
		}
	}
	classes := 0
	if hasLower {
		classes++
	}
	if hasUpper {
		classes++
	}
	if hasDigit {
		classes++
	}
	if classes < 2 {
		return false, "", "", ""
	}
	return true, SeverityHigh, "unprefixed-secret-assignment", "Unprefixed Credential Assignment"
}

func isLocalOrInternalHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || h == "localhost" || h == "host.docker.internal" {
		return true
	}
	// Single-label hostnames without a dot are Docker Compose / local cluster service names (e.g. hatchet-postgres, redis, db)
	if !strings.Contains(h, ".") && !strings.Contains(h, ":") {
		return true
	}
	for _, sfx := range []string{".local", ".localhost", ".internal", ".test", ".example", ".svc.cluster.local"} {
		if strings.HasSuffix(h, sfx) {
			return true
		}
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast()
	}
	return false
}

func trimJSONEscapeTail(s string) string {
	for {
		trimmed := s
		for _, sfx := range []string{`\n`, `\r`, `\t`, `\"`, `\\`} {
			trimmed = strings.TrimSuffix(trimmed, sfx)
		}
		if idx := strings.Index(trimmed, `\n`); idx > 0 {
			trimmed = trimmed[:idx]
		}
		if idx := strings.Index(trimmed, `\"`); idx > 0 {
			trimmed = trimmed[:idx]
		}
		if trimmed == s {
			return s
		}
		s = trimmed
	}
}

func Mask(secret string) string {
	if strings.HasPrefix(secret, "-----BEGIN ") {
		return secret[:min(28, len(secret))] + "•••"
	}
	if strings.Contains(secret, "://") && strings.Contains(secret, "@") {
		if u, err := url.Parse(secret); err == nil && u.User != nil {
			return u.Scheme + "://" + u.User.Username() + ":••••••@" + u.Host + u.Path
		}
	}
	if strings.HasPrefix(secret, "sk-ant-") {
		return "sk-ant-••••••••"
	}
	if strings.HasPrefix(secret, "sk-proj-") {
		return "sk-proj-••••••••"
	}
	if strings.HasPrefix(secret, "AIzaSy") {
		return "AIzaSy••••••••"
	}
	if strings.HasPrefix(secret, "https://hooks.slack.com/services/") {
		return "https://hooks.slack.com/services/••••••••"
	}
	if idx := strings.IndexByte(secret, '_'); idx > 0 && idx <= 10 {
		return secret[:idx+1] + "••••••••"
	}
	return secret[:min(4, len(secret))] + "••••••••"
}

func Fingerprint(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:8])
}

func isLikelyPlaceholder(s string) bool {
	lower := strings.ToLower(s)
	for _, tok := range placeholderTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	if len(s) >= 16 && shannonEntropy(s) < 2.2 {
		return true
	}
	if strings.Contains(s, "[REDACTED:") {
		return true
	}
	return false
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[byte]float64, 64)
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range freq {
		p := c / n
		ent -= p * math.Log2(p)
	}
	return ent
}
