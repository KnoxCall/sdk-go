package knoxcall

// AI Gateway control plane in Test mode — wave-3 row 3-87 (sdk/PARITY.md §11).
//
// Gateways, agents, agent tokens and the firewall/PII policies are not
// partitioned by mode on the server: each tenant has ONE copy, the one Live
// traffic uses. So a Test-mode credential reads them and is refused
// `403 ai_gateway_live_only` on every write. MCP servers ARE partitioned, so
// their writes still answer.
//
// The SDK needs no code for this — errorFromResponse keys on STATUS
// (PARITY §16) — so this pins what a caller sees: a *PermissionDeniedError
// whose APIError carries the code and the request id, not retried, while a
// read through the same client still unwraps the real {data, meta} envelope.

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"testing"
)

const liveOnlyBody = `{"error":{"type":"ai_gateway_live_only","message":"AI Gateway configuration (gateways, agents, agent tokens, firewall and PII policies) is shared with Live mode, so a Test-mode credential can read it but not change it. Make this change with a Live API key on api.knoxcall.com.","request_id":"req_live_only"}}`

var liveOnlyExempt = regexp.MustCompile(`/mcp-servers(/|$)|/(firewall-policies|pii-recognizers)/test$`)

func liveOnlyServer(t *testing.T) (*Client, func() []recordedRequest) {
	t.Helper()
	return envelopeServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || liveOnlyExempt.MatchString(r.URL.Path) {
			writeJSON(w, 200, `{"data":{"id":"ag_live","slug":"prod-assistant","firewall_policy_id":"fp_1"},"meta":{"request_id":"req_read"}}`)
			return
		}
		w.Header().Set("X-Request-Id", "req_live_only")
		writeJSON(w, 403, liveOnlyBody)
	})
}

func TestAIGatewayTestModeWritesAreTypedLiveOnlyRefusals(t *testing.T) {
	ctx := context.Background()
	name := "renamed"
	cases := []struct {
		method string
		call   func(c *Client) error
	}{
		{"CreateGateway", func(c *Client) error {
			_, err := c.AIGateway.CreateGateway(ctx, CreateAIGatewayInput{Name: "Prod", Slug: "prod"})
			return err
		}},
		{"UpdateGateway", func(c *Client) error {
			_, err := c.AIGateway.UpdateGateway(ctx, "gw_1", UpdateAIGatewayInput{Name: &name})
			return err
		}},
		{"DeleteGateway", func(c *Client) error {
			_, err := c.AIGateway.DeleteGateway(ctx, "gw_1")
			return err
		}},
		{"CreateAgent", func(c *Client) error {
			_, err := c.AIGateway.CreateAgent(ctx, "gw_1", CreateAIGatewayAgentInput{Name: "Copilot", Slug: "copilot"})
			return err
		}},
		{"UpdateAgent", func(c *Client) error {
			_, err := c.AIGateway.UpdateAgent(ctx, "ag_live", UpdateAIGatewayAgentInput{Name: &name})
			return err
		}},
		{"DeleteAgent", func(c *Client) error {
			_, err := c.AIGateway.DeleteAgent(ctx, "ag_live")
			return err
		}},
		{"MintToken", func(c *Client) error {
			_, err := c.AIGateway.MintToken(ctx, "ag_live", MintAIGatewayTokenInput{Kind: "agent"})
			return err
		}},
		{"RevokeToken", func(c *Client) error {
			_, err := c.AIGateway.RevokeToken(ctx, "ag_live", "tok_1")
			return err
		}},
		{"RevokeGatewayToken", func(c *Client) error {
			_, err := c.AIGateway.RevokeGatewayToken(ctx, "gw_1", "tok_1")
			return err
		}},
		{"DeleteFirewallPolicy", func(c *Client) error {
			_, err := c.AIGateway.DeleteFirewallPolicy(ctx, "fp_1")
			return err
		}},
		{"DeletePiiPolicy", func(c *Client) error {
			_, err := c.AIGateway.DeletePiiPolicy(ctx, "pp_1")
			return err
		}},
		{"DeletePiiRecognizer", func(c *Client) error {
			_, err := c.AIGateway.DeletePiiRecognizer(ctx, "rc_1")
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.method, func(t *testing.T) {
			c, requests := liveOnlyServer(t)
			err := tc.call(c)
			var pde *PermissionDeniedError
			if !errors.As(err, &pde) {
				t.Fatalf("%s: err = %v (%T), want *PermissionDeniedError", tc.method, err, err)
			}
			if pde.StatusCode != 403 || pde.Message != "ai_gateway_live_only" {
				t.Fatalf("%s: status=%d code=%q, want 403 ai_gateway_live_only", tc.method, pde.StatusCode, pde.Message)
			}
			if pde.RequestID != "req_live_only" {
				t.Fatalf("%s: RequestID = %q, want req_live_only", tc.method, pde.RequestID)
			}
			// A 403 is not retryable: the same Test credential gets the same answer.
			if n := len(requests()); n != 1 {
				t.Fatalf("%s: %d API requests, want exactly 1", tc.method, n)
			}
		})
	}
}

func TestAIGatewayTestModeReadStillReturnsTheRow(t *testing.T) {
	c, _ := liveOnlyServer(t)
	agent, err := c.AIGateway.GetAgent(context.Background(), "ag_live")
	if err != nil || agent.ID != "ag_live" || agent.FirewallPolicyID == nil || *agent.FirewallPolicyID != "fp_1" {
		t.Fatalf("GetAgent = %+v, %v; want the row unwrapped", agent, err)
	}
}

func TestAIGatewayTestModeMcpServerWriteIsNotRefused(t *testing.T) {
	c, _ := liveOnlyServer(t)
	name := "tools"
	server, err := c.AIGateway.UpdateMcpServer(context.Background(), "mcp_test", UpdateAIGatewayMcpServerInput{Name: &name})
	if err != nil || server.ID != "ag_live" {
		t.Fatalf("UpdateMcpServer = %+v, %v; want a served write", server, err)
	}
}
