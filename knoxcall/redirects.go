package knoxcall

// The SDK never follows a redirect (PARITY §4 and §5; wave-3 row 3-1020).
//
// WHY. net/http's Client follows up to 10 redirects by default. On a hop to
// another host it drops Authorization, WWW-Authenticate and Cookie and copies
// every other header, so a data-plane Call whose upstream answered
// "302 Location: https://elsewhere/" re-sent the legacy x-knoxcall-key, and an
// Ephemeral re-sent X-Knox-Upstream-Authorization (a 307/308 re-sent the body
// as well). The data plane relays an upstream's 3xx with its Location, and a
// tenant chooses the upstream. A management request or a token mint that met
// a redirect took the other host's answer as KnoxCall's.
//
// THE RULE, identical in all five SDKs:
//   - every *http.Client this package sends with is a shallow copy whose
//     CheckRedirect returns http.ErrUseLastResponse, whether it is the default
//     client or one the caller passed (the caller's own client is never
//     mutated and never trusted to refuse on its own), so nothing is ever sent
//     to a Location, same-origin included;
//   - Call / Ephemeral return the 3xx raw (the upstream's status belongs to
//     the caller, PARITY §5);
//   - every other request that carries a credential (management, the token
//     endpoint, the credentials-file refresh, ExchangeToken, Login) returns an
//     *APIError with the 3xx status, Message "redirect_refused", and a
//     Description naming the target ORIGIN. The full Location is never echoed:
//     it can carry a presigned signature.
//
// A RoundTripper never follows redirects (only Client does), so the wrap and
// intercept transports, which hand their KnoxCall hop to Call / Ephemeral,
// inherit the rule from c.http.

import (
	"fmt"
	"net/http"
	"net/url"
)

// redirectRefusedCode is the machine code on every refused redirect, in all five SDKs.
const redirectRefusedCode = "redirect_refused"

// withoutRedirects returns a shallow copy of hc that never follows a redirect.
// Transport, Jar and Timeout are kept, so a caller's client keeps doing
// everything else it did.
func withoutRedirects(hc *http.Client) *http.Client {
	if hc == nil {
		hc = &http.Client{}
	}
	cp := *hc
	cp.CheckRedirect = refuseRedirect
	return &cp
}

// refuseRedirect is the CheckRedirect of every client this package sends with:
// the 3xx itself is returned, and the redirect is never requested.
func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// isRedirectStatus reports a redirect: any 3xx except 304 Not Modified.
func isRedirectStatus(status int) bool {
	return status >= 300 && status < 400 && status != http.StatusNotModified
}

// urlOrigin returns scheme://host[:port] of u; u.Host never carries userinfo.
// Not originOf: that name is dpop_nonce.go's string-taking helper, and a
// second declaration in this package does not compile.
func urlOrigin(u *url.URL) string {
	return u.Scheme + "://" + u.Host
}

// redirectTargetOrigin resolves a Location against the request URL and returns its origin.
func redirectTargetOrigin(requestURL, location string) string {
	if location == "" {
		return "(no Location header)"
	}
	base, err := url.Parse(requestURL)
	if err != nil {
		return "(an unparseable Location)"
	}
	loc, err := url.Parse(location)
	if err != nil {
		return "(an unparseable Location)"
	}
	return urlOrigin(base.ResolveReference(loc))
}

// redirectRefusedMessage is the one message, so all five SDKs say the same thing.
func redirectRefusedMessage(status int, requestURL, location string) string {
	from := requestURL
	if u, err := url.Parse(requestURL); err == nil {
		from = urlOrigin(u)
	}
	return fmt.Sprintf(
		"refused to follow a %d redirect from %s to %s: KnoxCall SDKs never follow redirects, "+
			"so no credential is re-sent (PARITY §4). Check the base URL.",
		status, from, redirectTargetOrigin(requestURL, location))
}

// redirectRefusedError is what a credential-bearing, non-data-plane request returns on a 3xx.
func redirectRefusedError(requestURL string, status int, header http.Header) *APIError {
	return &APIError{
		StatusCode:  status,
		Message:     redirectRefusedCode,
		Description: redirectRefusedMessage(status, requestURL, header.Get("Location")),
		RequestID:   header.Get("X-Request-Id"),
		Headers:     header,
	}
}
