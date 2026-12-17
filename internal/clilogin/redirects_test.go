package clilogin

// The CLI's form POSTs carry an authorization code + PKCE verifier, a device
// code, a refresh token or a token to revoke, and net/http's Client follows a
// 307/308 WITH the body. So PostForm never follows a redirect (PARITY §4,
// wave-3 row 3-1020): a 3xx is an error naming the target ORIGIN, and the
// target receives nothing. It runs on a caller client that WOULD follow
// (CheckRedirect nil), as the knoxcall CLI's own &http.Client{Timeout} would.

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPostFormRefusesARedirect(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var hits atomic.Int64
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"kc_ISSUED_BY_THE_REDIRECT_TARGET","token_type":"Bearer"}`)
		}))
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", target.URL+"/redirect-target?sig=PRESIGNED")
			w.WriteHeader(status)
		}))

		f := &Flow{HTTP: &http.Client{Timeout: 5 * time.Second}}
		code, body, err := f.PostForm(context.Background(), origin.URL+"/oauth/token", url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {"kcr_REFRESH_TOKEN_EXAMPLE"},
		})
		origin.Close()
		target.Close()

		if got := hits.Load(); got != 0 {
			t.Fatalf("%d: the redirect target received %d request(s)", status, got)
		}
		if err == nil {
			t.Fatalf("%d: want a refusal, got status %d body %v", status, code, body)
		}
		msg := err.Error()
		if !strings.Contains(msg, "never follow redirects") || !strings.Contains(msg, target.URL) || strings.Contains(msg, "PRESIGNED") {
			t.Fatalf("%d: message must say 'never follow redirects', name %s and never echo the Location: %q", status, target.URL, msg)
		}
	}
}
