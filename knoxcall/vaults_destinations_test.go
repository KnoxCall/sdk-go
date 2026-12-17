package knoxcall

// Wave-3 row 3-74 (../../PARITY.md, "A pan vault's allowed_destinations"): on a
// pan vault, ADDING a host to allowed_destinations needs
// vaults:widen_destinations; removing one needs vaults:write only. The mocks
// are the server's own bodies (src/client-api/vaults.ts).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

const panVaultJSON = `{"id":"v_2","tenant_id":"t","name":"cards","token_format":"pan","crypto_key_id":"k_2","custody_mode":"managed","default_ttl_seconds":null,"metadata_jsonb":{},"description":null,"enabled":true,"allowed_destinations":["api.stripe.com"],"created_at":"","updated_at":"","created_by":null,"sandbox":false}`

func TestVaultUpdateAllowedDestinations(t *testing.T) {
	answer := "ok"
	c, requests := envelopeServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch || r.URL.Path != "/v1/vaults/cards" {
			writeJSON(w, 404, `{"error":{"type":"not_found","message":"no","request_id":"req_0"}}`)
			return
		}
		switch answer {
		case "widen":
			writeJSON(w, 403, `{"error":{"type":"forbidden","message":"Permission denied: widen_destinations on vault (cards) — no matching allow rule. Adding a destination to a 'pan' vault's allowed_destinations needs the vaults:widen_destinations permission (vault:widen_destinations), which no role or key preset holds by default; narrowing the list needs only vaults:write.","request_id":"req_2"}}`)
		case "race":
			writeJSON(w, 409, `{"error":{"type":"vault_destinations_changed","message":"vault 'cards' had its allowed_destinations changed while this change was being checked, so nothing was written. Reload the vault and try again.","request_id":"req_3"}}`)
		default:
			writeJSON(w, 200, `{"data":`+panVaultJSON+`,"meta":{"request_id":"req_1"}}`)
		}
	})
	ctx := context.Background()

	narrow := []string{"api.stripe.com"}
	v, err := c.Vaults.Update(ctx, "cards", UpdateVaultInput{AllowedDestinations: &narrow})
	if err != nil {
		t.Fatalf("narrowing: %v", err)
	}
	if len(v.AllowedDestinations) != 1 || v.AllowedDestinations[0] != "api.stripe.com" {
		t.Fatalf("allowed_destinations not unwrapped from {data, meta}: %#v", v.AllowedDestinations)
	}
	var sent map[string]any
	reqs := requests()
	if err := json.Unmarshal(reqs[len(reqs)-1].Body, &sent); err != nil {
		t.Fatalf("body: %v", err)
	}
	if got, ok := sent["allowed_destinations"].([]any); !ok || len(got) != 1 || got[0] != "api.stripe.com" {
		t.Fatalf("allowed_destinations not sent: %s", reqs[len(reqs)-1].Body)
	}

	// nil leaves the list alone: the key is not sent at all.
	desc := "x"
	if _, err := c.Vaults.Update(ctx, "cards", UpdateVaultInput{Description: &desc}); err != nil {
		t.Fatalf("description update: %v", err)
	}
	reqs = requests()
	if strings.Contains(string(reqs[len(reqs)-1].Body), "allowed_destinations") {
		t.Fatalf("an unset AllowedDestinations was sent: %s", reqs[len(reqs)-1].Body)
	}

	answer = "widen"
	widen := []string{"api.stripe.com", "collector.attacker.example"}
	_, err = c.Vaults.Update(ctx, "cards", UpdateVaultInput{AllowedDestinations: &widen})
	var denied *PermissionDeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("a widening refusal must be *PermissionDeniedError, got %T %v", err, err)
	}
	if denied.Message != "forbidden" || !strings.Contains(denied.Detail, "vaults:widen_destinations") {
		t.Fatalf("the refusal must name the permission: %#v", denied.APIError)
	}

	answer = "race"
	_, err = c.Vaults.Update(ctx, "cards", UpdateVaultInput{AllowedDestinations: &narrow})
	var conflict *ConflictError
	if !errors.As(err, &conflict) || conflict.Message != "vault_destinations_changed" {
		t.Fatalf("a race must be *ConflictError vault_destinations_changed, got %T %v", err, err)
	}
}
