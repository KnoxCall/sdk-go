package knoxcall

// Row 3-909 (founder decision F-211): the mtls_thumbprint client credential is
// retired. The server refuses to create or re-enable one with 400
// credential_kind_retired and lists an existing one with "retired": true.
// Mocks return the REAL {data, meta} / {error} envelopes.

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

func TestListCredentialsDecodesRetired(t *testing.T) {
	c, _ := envelopeServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, `{"data":[{"id":"cred_1","client_id":"c_1","kind":"ip","enabled":true,"retired":false},{"id":"cred_2","client_id":"c_1","kind":"mtls_thumbprint","enabled":true,"retired":true}],"meta":{"request_id":"req_1"}}`)
	})
	creds, err := c.Clients.ListCredentials(context.Background(), "c_1")
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if len(creds) != 2 || creds[0].Retired || !creds[1].Retired {
		t.Fatalf("creds = %+v, want ip retired=false then mtls_thumbprint retired=true", creds)
	}
}

func TestCreateRetiredCredentialKindSurfacesItsCode(t *testing.T) {
	c, _ := envelopeServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 400, `{"error":{"type":"credential_kind_retired","message":"Credential kind 'mtls_thumbprint' is retired.","request_id":"req_1"}}`)
	})
	_, err := c.Clients.CreateCredential(context.Background(), "c_1", "mtls_thumbprint", "rack-4", map[string]any{"mode": "issue"})
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("err = %v, want *APIError", err)
	}
	if apiErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("StatusCode = %d, want 400", apiErr.StatusCode)
	}
	if apiErr.Message != "credential_kind_retired" {
		t.Fatalf("code = %q, want credential_kind_retired", apiErr.Message)
	}
}
