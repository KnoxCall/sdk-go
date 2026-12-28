package knoxcall

// The KNOXCALL_INTERCEPT=observe grammar, driven by the CROSS-LANGUAGE fixture
// sdk/fixtures/intercept-observe.json (PARITY 21.1). Observe-only is the pilot
// switch: nothing is rerouted, and uncovered credentialed calls are still
// reported. A spelling accepted here and not in another SDK would leave one
// language rerouting production traffic while the operator believes it is only
// watching, so the grammar is the shared file, read from the monorepo path; a
// missing file FAILS rather than skips.

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type observeModeFixture struct {
	Cases []killSwitchCase `json:"cases"`
}

func loadObserveModeCases(t *testing.T, name string) []killSwitchCase {
	t.Helper()
	path := filepath.Join("..", "..", "fixtures", name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var fx observeModeFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if len(fx.Cases) == 0 {
		t.Fatalf("%s has no cases", path)
	}
	return fx.Cases
}

func TestInterceptObserveModeSharedFixture(t *testing.T) {
	sawTrue, sawFalse := false, false
	for _, c := range loadObserveModeCases(t, "intercept-observe.json") {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			if c.Value == nil {
				os.Unsetenv("KNOXCALL_INTERCEPT")
			} else {
				t.Setenv("KNOXCALL_INTERCEPT", *c.Value)
			}
			if got := interceptObserveMode(); got != c.Expect {
				t.Fatalf("KNOXCALL_INTERCEPT=%q: observe mode = %v, want %v", valueOf(c.Value), got, c.Expect)
			}
		})
		if c.Expect {
			sawTrue = true
		} else {
			sawFalse = true
		}
	}
	if !sawTrue || !sawFalse {
		t.Fatalf("the fixture must contain both verdicts (true=%v false=%v)", sawTrue, sawFalse)
	}
}

// One value can never mean both "off" and "observe": the two switches share
// one variable, and a value both predicates accepted would be undefined.
func TestInterceptObserveModeAndKillSwitchNeverBothHold(t *testing.T) {
	var values []string
	for _, name := range []string{"intercept-observe.json", "intercept-kill-switch.json"} {
		for _, c := range loadObserveModeCases(t, name) {
			if c.Value != nil {
				values = append(values, *c.Value)
			}
		}
	}
	for _, v := range values {
		t.Setenv("KNOXCALL_INTERCEPT", v)
		if interceptObserveMode() && interceptKillSwitch() {
			t.Fatalf("KNOXCALL_INTERCEPT=%q is both observe-only and off", v)
		}
	}
}

func TestInterceptObserveModeReroutesNothingAndReportsOnlyUncovered(t *testing.T) {
	prev := http.DefaultTransport
	// The SDK's own client is pinned to the pre-install transport, as in
	// TestInterceptSwapsDefaultTransportAndRestores.
	c, _, srv := newInterceptHarness(t, func(o *Options) { o.HTTPClient = &http.Client{Transport: prev} })
	srv.setManifests(manifestHubspot)
	fake := &recordingTransport{}
	base := &splitTransport{ownHost: hostOf(c.baseURL), real: prev, fake: fake}
	var mu sync.Mutex
	var rerouted []RerouteInfo
	h, err := c.Wrap.Intercept(context.Background(), WithHosts("api.resend.com"), WithBaseTransport(base),
		WithOnReroute(func(i RerouteInfo) { mu.Lock(); rerouted = append(rerouted, i); mu.Unlock() }))
	if err != nil {
		t.Fatalf("Intercept: %v", err)
	}
	t.Cleanup(h.Stop)
	mustWait(t, h.Transport())
	if h.Transport().Manifest() == nil {
		t.Fatalf("non-vacuous: the manifest must be loaded, or hubapi is merely unlisted")
	}
	reroutes := func() int { mu.Lock(); defer mu.Unlock(); return len(rerouted) }

	do := func(method, u string, hdr map[string]string) {
		t.Helper()
		req, _ := http.NewRequest(method, u, strings.NewReader("body"))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		doOK(t, http.DefaultClient, req)
	}
	t.Setenv("KNOXCALL_INTERCEPT", " Observe ")
	do("GET", "https://api.hubapi.com/crm/v3/objects", map[string]string{"Authorization": "Bearer hub"}) // a Route covers it
	do("POST", "https://api.resend.com/emails", map[string]string{"Authorization": "Bearer re"})         // listed (ephemeral)
	do("POST", "https://a.klaviyo.com/api/profiles", map[string]string{"Authorization": "Bearer kl"})    // uncovered
	if fake.calls != 3 || reroutes() != 0 {
		t.Fatalf("observe mode rerouted: base calls = %d (want 3), reroutes = %+v", fake.calls, rerouted)
	}
	obs := h.Transport().observer.pending()
	if len(obs) != 1 || obs[0].Host != "a.klaviyo.com" {
		t.Fatalf("only the uncovered call may be observed: %+v", obs)
	}

	// Read per request, like the kill switch: unset, the same call reroutes.
	t.Setenv("KNOXCALL_INTERCEPT", "")
	do("GET", "https://api.hubapi.com/crm/v3/objects", map[string]string{"Authorization": "Bearer hub"})
	if fake.calls != 3 || reroutes() != 1 {
		t.Fatalf("the control: with the switch unset the covered call must reroute (base calls %d, reroutes %d)", fake.calls, reroutes())
	}
}
