package verify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type Status string

const (
	StatusActive       Status = "ACTIVE"
	StatusRevoked      Status = "REVOKED"
	StatusUnverifiable Status = "UNVERIFIABLE"
	StatusError        Status = "ERROR"
)

type Result struct {
	Status Status `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type Target struct {
	Fingerprint string
	RuleID      string
	Raw         string
}

type Verifier struct {
	client   *http.Client
	baseURLs map[string]string // optional overrides for deterministic unit tests
}

func New() *Verifier {
	return &Verifier{
		client: &http.Client{
			Timeout: 4 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		baseURLs: map[string]string{},
	}
}

// NewWithClient allows unit tests to inject an httptest client & endpoint overrides.
func NewWithClient(client *http.Client, baseURLs map[string]string) *Verifier {
	if baseURLs == nil {
		baseURLs = map[string]string{}
	}
	return &Verifier{client: client, baseURLs: baseURLs}
}

func (v *Verifier) endpoint(key, def string) string {
	if u, ok := v.baseURLs[key]; ok && u != "" {
		return u
	}
	return def
}

// VerifyBatch deduplicates targets by fingerprint and verifies them concurrently (max 6 workers)
// using strictly read-only vendor identity endpoints. Raw secrets are never stored or returned.
func (v *Verifier) VerifyBatch(ctx context.Context, targets []Target) map[string]Result {
	unique := make([]Target, 0, len(targets))
	seen := make(map[string]bool, len(targets))
	for _, t := range targets {
		if t.Fingerprint == "" || seen[t.Fingerprint] {
			continue
		}
		seen[t.Fingerprint] = true
		unique = append(unique, t)
	}

	results := make(map[string]Result, len(unique))
	if len(unique) == 0 {
		return results
	}

	jobs := make(chan Target, len(unique))
	for _, t := range unique {
		jobs <- t
	}
	close(jobs)

	workers := 6
	if len(unique) < workers {
		workers = len(unique)
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				res := v.VerifyOne(ctx, t.RuleID, t.Raw)
				mu.Lock()
				results[t.Fingerprint] = res
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return results
}

// VerifyOne performs a single read-only credential check against the issuing vendor's auth endpoint.
func (v *Verifier) VerifyOne(ctx context.Context, ruleID, raw string) Result {
	switch ruleID {
	case "stripe-live-key", "stripe-test-key":
		return v.checkStripe(ctx, raw)
	case "github-token", "github-pat":
		return v.checkGitHub(ctx, raw)
	case "slack-token":
		return v.checkSlack(ctx, raw)
	case "anthropic-api-key":
		return v.checkAnthropic(ctx, raw)
	case "openai-api-key", "openai-legacy-key":
		return v.checkOpenAI(ctx, raw)
	case "resend-api-key":
		return v.checkResend(ctx, raw)
	case "doppler-token":
		return v.checkDoppler(ctx, raw)
	case "huggingface-token":
		return v.checkHuggingFace(ctx, raw)
	case "linear-api-key":
		return v.checkLinear(ctx, raw)
	default:
		return Result{Status: StatusUnverifiable}
	}
}

func (v *Verifier) do(ctx context.Context, method, targetURL string, headers map[string]string, body string) (int, []byte, error) {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "stopbar-verify/0.2")
	for k, val := range headers {
		req.Header.Set(k, val)
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	return resp.StatusCode, b, nil
}

func (v *Verifier) checkStripe(ctx context.Context, key string) Result {
	code, body, err := v.do(ctx, http.MethodGet, v.endpoint("stripe", "https://api.stripe.com/v1/account"),
		map[string]string{"Authorization": "Bearer " + key}, "")
	if err != nil {
		return Result{Status: StatusError, Detail: "network error"}
	}
	if code == 200 {
		var acc struct {
			ID       string `json:"id"`
			Livemode bool   `json:"livemode"`
		}
		_ = json.Unmarshal(body, &acc)
		if acc.ID != "" {
			return Result{Status: StatusActive, Detail: "stripe account " + acc.ID}
		}
		return Result{Status: StatusActive, Detail: "valid stripe key"}
	}
	if code == 403 {
		// Restricted key without account:read is still a live, valid Stripe key.
		return Result{Status: StatusActive, Detail: "restricted stripe key"}
	}
	if code == 401 {
		return Result{Status: StatusRevoked, Detail: "rejected by Stripe"}
	}
	return Result{Status: StatusError, Detail: "HTTP status"}
}

func (v *Verifier) checkGitHub(ctx context.Context, key string) Result {
	code, body, err := v.do(ctx, http.MethodGet, v.endpoint("github", "https://api.github.com/user"),
		map[string]string{"Authorization": "Bearer " + key, "Accept": "application/vnd.github+json"}, "")
	if err != nil {
		return Result{Status: StatusError, Detail: "network error"}
	}
	if code == 200 {
		var u struct {
			Login string `json:"login"`
		}
		_ = json.Unmarshal(body, &u)
		if u.Login != "" {
			return Result{Status: StatusActive, Detail: "github @" + u.Login}
		}
		return Result{Status: StatusActive}
	}
	if code == 401 {
		return Result{Status: StatusRevoked}
	}
	return Result{Status: StatusError}
}

func (v *Verifier) checkSlack(ctx context.Context, key string) Result {
	code, body, err := v.do(ctx, http.MethodPost, v.endpoint("slack", "https://slack.com/api/auth.test"),
		map[string]string{"Authorization": "Bearer " + key}, "")
	if err != nil {
		return Result{Status: StatusError, Detail: "network error"}
	}
	if code == 200 {
		var res struct {
			OK   bool   `json:"ok"`
			Team string `json:"team"`
		}
		if json.Unmarshal(body, &res) == nil {
			if res.OK {
				return Result{Status: StatusActive, Detail: "slack team " + res.Team}
			}
			return Result{Status: StatusRevoked}
		}
	}
	return Result{Status: StatusError}
}

func (v *Verifier) checkAnthropic(ctx context.Context, key string) Result {
	code, _, err := v.do(ctx, http.MethodGet, v.endpoint("anthropic", "https://api.anthropic.com/v1/models"),
		map[string]string{"x-api-key": key, "anthropic-version": "2023-06-01"}, "")
	if err != nil {
		return Result{Status: StatusError, Detail: "network error"}
	}
	if code == 200 {
		return Result{Status: StatusActive, Detail: "valid anthropic key"}
	}
	if code == 401 {
		return Result{Status: StatusRevoked}
	}
	return Result{Status: StatusError}
}

func (v *Verifier) checkOpenAI(ctx context.Context, key string) Result {
	code, _, err := v.do(ctx, http.MethodGet, v.endpoint("openai", "https://api.openai.com/v1/models"),
		map[string]string{"Authorization": "Bearer " + key}, "")
	if err != nil {
		return Result{Status: StatusError, Detail: "network error"}
	}
	if code == 200 {
		return Result{Status: StatusActive, Detail: "valid openai key"}
	}
	if code == 401 {
		return Result{Status: StatusRevoked}
	}
	return Result{Status: StatusError}
}

func (v *Verifier) checkResend(ctx context.Context, key string) Result {
	code, body, err := v.do(ctx, http.MethodGet, v.endpoint("resend", "https://api.resend.com/domains"),
		map[string]string{"Authorization": "Bearer " + key}, "")
	if err != nil {
		return Result{Status: StatusError, Detail: "network error"}
	}
	if code == 200 {
		return Result{Status: StatusActive, Detail: "full-access resend key"}
	}
	if code == 401 || code == 403 {
		lower := strings.ToLower(string(body))
		if strings.Contains(lower, "restricted") || strings.Contains(lower, "only send") {
			return Result{Status: StatusActive, Detail: "sending-only resend key"}
		}
		return Result{Status: StatusRevoked}
	}
	return Result{Status: StatusError}
}

func (v *Verifier) checkDoppler(ctx context.Context, key string) Result {
	code, _, err := v.do(ctx, http.MethodGet, v.endpoint("doppler", "https://api.doppler.com/v3/me"),
		map[string]string{"Authorization": "Bearer " + key}, "")
	if err != nil {
		return Result{Status: StatusError, Detail: "network error"}
	}
	if code == 200 {
		return Result{Status: StatusActive, Detail: "valid doppler token"}
	}
	if code == 401 {
		return Result{Status: StatusRevoked}
	}
	return Result{Status: StatusError}
}

func (v *Verifier) checkHuggingFace(ctx context.Context, key string) Result {
	code, _, err := v.do(ctx, http.MethodGet, v.endpoint("huggingface", "https://huggingface.co/api/whoami-v2"),
		map[string]string{"Authorization": "Bearer " + key}, "")
	if err != nil {
		return Result{Status: StatusError, Detail: "network error"}
	}
	if code == 200 {
		return Result{Status: StatusActive}
	}
	if code == 401 {
		return Result{Status: StatusRevoked}
	}
	return Result{Status: StatusError}
}

func (v *Verifier) checkLinear(ctx context.Context, key string) Result {
	code, body, err := v.do(ctx, http.MethodPost, v.endpoint("linear", "https://api.linear.app/graphql"),
		map[string]string{"Authorization": key, "Content-Type": "application/json"}, `{"query":"{ viewer { id } }"}`)
	if err != nil {
		return Result{Status: StatusError, Detail: "network error"}
	}
	if code == 200 && strings.Contains(string(body), `"viewer"`) && !strings.Contains(string(body), `"errors"`) {
		return Result{Status: StatusActive}
	}
	if code == 401 || strings.Contains(string(body), "AUTHENTICATION_ERROR") {
		return Result{Status: StatusRevoked}
	}
	return Result{Status: StatusError}
}
