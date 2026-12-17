package knoxcall

// The no-redirect rule (PARITY §4 and §5, wave-3 row 3-1020), driven by the
// cross-language fixture sdk/fixtures/redirect-policy.json over two REAL local
// origins (two httptest servers; a second port is a second origin). Node,
// python, php and ruby run the same cases.
//
// Before the fix, net/http's Client followed: the target received
// x-knoxcall-key, X-Knox-Upstream-Authorization and the 307/308 body, and a
// mint adopted the target's token. Every case runs twice: on the default
// client, and on a caller-supplied client whose CheckRedirect is nil (it WOULD
// follow), which the SDK must send with a refusing copy of, never mutating it.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type redirectCase struct {
	Name       string `json:"name"`
	Surface    string `json:"surface"`
	Credential string `json:"credential"`
	Method     string `json:"method"`
	Status     int    `json:"status"`
	Target     string `json:"target"`
	Expect     struct {
		Outcome        string `json:"outcome"`
		TargetRequests int    `json:"target_requests"`
	} `json:"expect"`
}

type redirectFixture struct {
	Credentials map[string]string `json:"credentials"`
	Cases       []redirectCase    `json:"cases"`
}

func loadRedirectFixture(t *testing.T) redirectFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "redirect-policy.json"))
	if err != nil {
		t.Fatalf("read sdk/fixtures/redirect-policy.json: %v", err)
	}
	var f redirectFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("parse sdk/fixtures/redirect-policy.json: %v", err)
	}
	return f
}

type redirectSeen struct {
	path    string
	headers http.Header
	body    string
}

type redirectRecorder struct {
	mu   sync.Mutex
	reqs []redirectSeen
}

func (r *redirectRecorder) add(req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs = append(r.reqs, redirectSeen{path: req.URL.RequestURI(), headers: req.Header.Clone(), body: string(b)})
}

func (r *redirectRecorder) list() []redirectSeen {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]redirectSeen(nil), r.reqs...)
}

const redirectTargetPath = "/redirect-target"

// writeLooksLikeSuccess answers like every success would, so a follow can
// never be masked by the target failing.
func writeLooksLikeSuccess(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"access_token":"kc_ISSUED_BY_THE_REDIRECT_TARGET","token_type":"Bearer","expires_in":3600,"data":{"slug":"acme"}}`)
}

func redirectUnderTest(c redirectCase, path string) bool {
	switch c.Surface {
	case "token":
		return strings.HasPrefix(path, "/oauth/token")
	case "management":
		return strings.HasPrefix(path, "/v1/account")
	case "ephemeral":
		return strings.HasPrefix(path, "/v1/proxy")
	}
	return strings.HasPrefix(path, "/report/42")
}

// redirectOrigins starts A (the KnoxCall the client is configured with) and
// B. A answers the request under test with the case's 3xx and a Location on
// B (cross_origin) or on A itself (same_origin). It returns A's URL, the
// target's origin, and the recorders for the target and for A's other requests.
func redirectOrigins(t *testing.T, c redirectCase) (string, string, *redirectRecorder, *redirectRecorder) {
	t.Helper()
	bSeen, aTarget, aUnder := &redirectRecorder{}, &redirectRecorder{}, &redirectRecorder{}
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bSeen.add(r)
		writeLooksLikeSuccess(w)
	}))
	t.Cleanup(b.Close)
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, redirectTargetPath) {
			aTarget.add(r)
			writeLooksLikeSuccess(w)
			return
		}
		aUnder.add(r)
		if !redirectUnderTest(c, r.URL.Path) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		where := b.URL
		if c.Target == "same_origin" {
			where = "http://" + r.Host // A itself, read from the request: no shared variable
		}
		w.Header().Set("Location", where+redirectTargetPath+"?sig=PRESIGNED")
		w.WriteHeader(c.Status)
		_, _ = io.WriteString(w, "moved")
	}))
	t.Cleanup(a.Close)
	if c.Target == "same_origin" {
		return a.URL, a.URL, aTarget, aUnder
	}
	return a.URL, b.URL, bSeen, aUnder
}

func redirectClient(t *testing.T, f redirectFixture, c redirectCase, base string, hc *http.Client) *Client {
	t.Helper()
	opts := Options{
		Tenant:         "acme",
		BaseURL:        base,
		ProxyBaseURL:   base,
		HTTPClient:     hc,
		RetryBaseDelay: time.Millisecond,
		RetryMaxDelay:  2 * time.Millisecond,
	}
	switch c.Credential {
	case "legacy_key":
		opts.APIKey = f.Credentials["legacy_key"]
	case "oauth_token":
		opts.APIKey = f.Credentials["oauth_token"]
	default:
		opts.ClientID = f.Credentials["client_id"]
		opts.ClientSecret = f.Credentials["client_secret"]
	}
	cl, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return cl
}

func driveRedirect(ctx context.Context, cl *Client, f redirectFixture, c redirectCase) (*http.Response, error) {
	switch c.Surface {
	case "call":
		opts := &CallOptions{Method: c.Method, Path: "/report/42"}
		if c.Method != http.MethodGet {
			opts.Body = map[string]int{"a": 1}
		}
		return cl.Call(ctx, "exports", opts)
	case "ephemeral":
		return cl.Ephemeral(ctx, "https://api.provider.example/v1/x", &EphemeralOptions{
			Method:                c.Method,
			Body:                  map[string]int{"a": 1},
			UpstreamAuthorization: f.Credentials["upstream_authorization"],
		})
	}
	// management, and token (the mint runs first, for the management GET)
	var out map[string]any
	return nil, cl.do(ctx, requestOpts{method: http.MethodGet, path: "/v1/account"}, &out)
}

func TestRedirectPolicyFixture(t *testing.T) {
	f := loadRedirectFixture(t)
	outcomes := map[string]bool{}
	targets := map[string]bool{}
	for _, c := range f.Cases {
		outcomes[c.Expect.Outcome] = true
		targets[c.Target] = true
	}
	if !outcomes["raw_3xx"] || !outcomes["redirect_refused"] || !targets["cross_origin"] || !targets["same_origin"] {
		t.Fatalf("fixture must cover both outcomes and both targets: %v %v", outcomes, targets)
	}

	clients := []struct {
		name string
		make func() *http.Client
	}{
		{"default client", func() *http.Client { return nil }},
		{"caller client that would follow", func() *http.Client { return &http.Client{Timeout: 5 * time.Second} }},
	}
	for _, cc := range clients {
		for _, c := range f.Cases {
			t.Run(cc.name+"/"+c.Name, func(t *testing.T) {
				base, targetOrigin, target, underTest := redirectOrigins(t, c)
				hc := cc.make()
				cl := redirectClient(t, f, c, base, hc)
				res, err := driveRedirect(context.Background(), cl, f, c)
				if res != nil {
					defer res.Body.Close()
				}

				if got := target.list(); len(got) != c.Expect.TargetRequests {
					t.Fatalf("the redirect target %s received %d request(s), want %d: %+v", targetOrigin, len(got), c.Expect.TargetRequests, got)
				}
				if got := underTest.list(); len(got) != 1 {
					t.Fatalf("origin A saw %d request(s), want exactly the one under test: %+v", len(got), got)
				}
				if hc != nil && hc.CheckRedirect != nil {
					t.Fatalf("the caller's *http.Client was mutated; the SDK must send with a copy")
				}

				if c.Expect.Outcome == "raw_3xx" {
					if err != nil {
						t.Fatalf("want the %d returned raw, got error %v", c.Status, err)
					}
					if res.StatusCode != c.Status {
						t.Fatalf("status = %d, want %d returned raw", res.StatusCode, c.Status)
					}
					if loc := res.Header.Get("Location"); !strings.HasPrefix(loc, targetOrigin) {
						t.Fatalf("Location = %q, want the relayed one on %s", loc, targetOrigin)
					}
					return
				}
				var ae *APIError
				if !errors.As(err, &ae) {
					t.Fatalf("want *APIError redirect_refused, got %v", err)
				}
				if ae.StatusCode != c.Status || ae.Message != "redirect_refused" {
					t.Fatalf("got status %d code %q, want %d redirect_refused", ae.StatusCode, ae.Message, c.Status)
				}
				msg := err.Error()
				if !strings.Contains(msg, "never follow redirects") || !strings.Contains(msg, targetOrigin) {
					t.Fatalf("message must say 'never follow redirects' and name %s: %q", targetOrigin, msg)
				}
				if strings.Contains(msg, "PRESIGNED") {
					t.Fatalf("message echoes the full Location (it can carry a presigned signature): %q", msg)
				}
			})
		}
	}
}

// ExchangeToken builds its own client (or takes the caller's): the subject
// token it posts IS the credential, so it gets the same rule.
func TestExchangeTokenRefusesARedirect(t *testing.T) {
	c := redirectCase{Surface: "exchange", Status: http.StatusTemporaryRedirect, Target: "cross_origin"}
	bSeen := &redirectRecorder{}
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bSeen.add(r)
		writeLooksLikeSuccess(w)
	}))
	t.Cleanup(b.Close)
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", b.URL+redirectTargetPath)
		w.WriteHeader(c.Status)
	}))
	t.Cleanup(a.Close)

	_, err := ExchangeToken(context.Background(), ExchangeTokenInput{SubjectToken: "eyJ.SUBJECT.sig"},
		&ExchangeTokenOptions{BaseURL: a.URL, HTTPClient: &http.Client{Timeout: 5 * time.Second}})
	if got := bSeen.list(); len(got) != 0 {
		t.Fatalf("the redirect target received the subject token: %+v", got)
	}
	var ae *APIError
	if !errors.As(err, &ae) || ae.Message != "redirect_refused" || !strings.Contains(err.Error(), b.URL) {
		t.Fatalf("want redirect_refused naming %s, got %v", b.URL, err)
	}
}

// redirectEverythingToB starts B, which records every request, and A, which
// answers every request with status and a Location on B. It returns A's URL,
// B's URL and B's recorder.
func redirectEverythingToB(t *testing.T, status int) (string, string, *redirectRecorder) {
	t.Helper()
	bSeen := &redirectRecorder{}
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bSeen.add(r)
		writeLooksLikeSuccess(w)
	}))
	t.Cleanup(b.Close)
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", b.URL+redirectTargetPath+"?sig=PRESIGNED")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "moved")
	}))
	t.Cleanup(a.Close)
	return a.URL, b.URL, bSeen
}

// assertRedirectRefused checks the error is redirect_refused for status,
// names target, and never echoes the full Location.
func assertRedirectRefused(t *testing.T, err error, status int, target string) {
	t.Helper()
	var ae *APIError
	if !errors.As(err, &ae) {
		t.Fatalf("want *APIError redirect_refused, got %v", err)
	}
	if ae.StatusCode != status || ae.Message != redirectRefusedCode {
		t.Fatalf("got status %d code %q, want %d %s", ae.StatusCode, ae.Message, status, redirectRefusedCode)
	}
	msg := err.Error()
	if !strings.Contains(msg, "never follow redirects") || !strings.Contains(msg, target) || strings.Contains(msg, "PRESIGNED") {
		t.Fatalf("message must say 'never follow redirects', name %s and never echo the Location: %q", target, msg)
	}
}

// Signup and ClaimSignup carry no API key, but the claim handle redeems a
// one-time API key, so they get the same rule. Both run on a caller client
// that WOULD follow (CheckRedirect nil).
func TestSignupRefusesARedirect(t *testing.T) {
	following := &http.Client{Timeout: 5 * time.Second}

	aURL, bURL, bSeen := redirectEverythingToB(t, http.StatusTemporaryRedirect)
	_, err := Signup(context.Background(), SignupInput{Email: "owner@example.com", TenantName: "Example"},
		&SignupOptions{BaseURL: aURL, HTTPClient: following})
	if got := bSeen.list(); len(got) != 0 {
		t.Fatalf("Signup: the redirect target received %+v", got)
	}
	var se *SignupError
	if !errors.As(err, &se) {
		t.Fatalf("Signup: want *SignupError, got %v", err)
	}
	assertRedirectRefused(t, err, http.StatusTemporaryRedirect, bURL)

	aURL, bURL, bSeen = redirectEverythingToB(t, http.StatusFound)
	_, err = ClaimSignup(context.Background(), "claim_EXAMPLE_handle", &SignupOptions{BaseURL: aURL, HTTPClient: following})
	if got := bSeen.list(); len(got) != 0 {
		t.Fatalf("ClaimSignup: the redirect target received the claim handle: %+v", got)
	}
	assertRedirectRefused(t, err, http.StatusFound, bURL)
}

// The `knoxcall login` credentials file's refresh grant posts a single-use
// refresh token. Run on the default client and on a caller client that WOULD
// follow.
func TestCredentialsFileRefreshRefusesARedirect(t *testing.T) {
	for _, hc := range []*http.Client{nil, {Timeout: 5 * time.Second}} {
		path := clearConstructionEnv(t)
		aURL, bURL, bSeen := redirectEverythingToB(t, http.StatusTemporaryRedirect)
		writeTestCreds(t, path, "default", credsRecord(aURL, func(rec map[string]any) {
			rec["access_token"] = "kc_old"
			rec["access_token_expires_at"] = formatCredentialsExpiry(time.Now().Add(-time.Minute))
		}))
		c, err := New(Options{HTTPClient: hc})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = c.getToken(context.Background())
		if got := bSeen.list(); len(got) != 0 {
			t.Fatalf("the redirect target received the refresh token: %+v", got)
		}
		assertRedirectRefused(t, err, http.StatusTemporaryRedirect, bURL)
		if hc != nil && hc.CheckRedirect != nil {
			t.Fatalf("the caller's *http.Client was mutated")
		}
	}
}
