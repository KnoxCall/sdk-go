package knoxcall

import (
	"encoding/json"
	"reflect"
	"testing"
)

// sdk/PARITY.md §22: the registered-key policy fields on PATCH. The three
// nullable bounds have THREE states and each must reach the wire as itself —
// nil omits the key, SetInt sets it, ClearInt sends JSON null (which clears the
// bound server-side). A plain *int could not spell the third.
func TestUpdateOAuthClientInputRegisteredKeyPolicyWire(t *testing.T) {
	on := true
	two := 2
	in := UpdateOAuthClientInput{
		RequireRegisteredKey:  &on,
		MaxRegisteredKeys:     &two,
		AccessTokenTTLSeconds: SetInt(600),
		MaxOutstandingTokens:  ClearInt(),
		// MintRatePerMinute left nil: must be OMITTED, never sent as null.
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	// allowed_scopes / redirect_uris carry no omitempty by design (see the
	// struct comment) and marshal as null, which the server treats as absent.
	delete(got, "allowed_scopes")
	delete(got, "redirect_uris")
	want := map[string]any{
		"require_registered_key":   true,
		"max_registered_keys":      float64(2),
		"access_token_ttl_seconds": float64(600),
		"max_outstanding_tokens":   nil,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("wire body = %s, want %v", raw, want)
	}
	if _, present := got["mint_rate_per_minute"]; present {
		t.Fatalf("an unset nullable bound was sent (%s) — null CLEARS it server-side", raw)
	}
}

// Row 3-2295, sdk/PARITY.md: CreateOAuthClientInput.GrantTypes has THREE wire
// states. An empty slice is sent as `[]`, which the server refuses with 400; a
// nil slice is sent as JSON null, which the server reads as absent and answers
// with its default ["client_credentials"]; a list is sent as given. With
// `omitempty` the empty slice vanished from the body, so an explicit request
// for no grants silently became the default.
func TestCreateOAuthClientInputGrantTypesWire(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want string
	}{
		{"an empty slice is sent as []", []string{}, `[]`},
		{"a nil slice is sent as null", nil, `null`},
		{"a list is sent as given", []string{"client_credentials"}, `["client_credentials"]`},
	}
	for _, c := range cases {
		raw, err := json.Marshal(CreateOAuthClientInput{Name: "probe", GrantTypes: c.in})
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]json.RawMessage
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		v, present := got["grant_types"]
		if !present {
			t.Errorf("%s: grant_types is absent from the wire body %s", c.name, raw)
			continue
		}
		if string(v) != c.want {
			t.Errorf("%s: grant_types = %s, want %s", c.name, v, c.want)
		}
	}
}
