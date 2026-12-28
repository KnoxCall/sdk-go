package knoxcall

import "context"

// Environment is a tenant environment. TenantID/Sandbox are present on the
// Create/Update full-row responses only.
type Environment struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	DisplayName string  `json:"display_name"`
	Description *string `json:"description"`
	Color       string  `json:"color"`
	IsDefault   bool    `json:"is_default"`
	CreatedAt   string  `json:"created_at"`

	// Create/Update only.
	TenantID string `json:"tenant_id"`
	Sandbox  bool   `json:"sandbox"`
}

type CreateEnvironmentInput struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name,omitempty"`
	Description string `json:"description,omitempty"`
	Color       string `json:"color,omitempty"`
	IsDefault   *bool  `json:"is_default,omitempty"`
}

type UpdateEnvironmentInput struct {
	Name        *string `json:"name,omitempty"`
	DisplayName *string `json:"display_name,omitempty"`
	Description *string `json:"description,omitempty"`
	Color       *string `json:"color,omitempty"`
	IsDefault   *bool   `json:"is_default,omitempty"`
}

type EnvironmentsResource struct{ c *Client }

// List returns every environment (bare array — this endpoint has no
// pagination).
func (r *EnvironmentsResource) List(ctx context.Context) ([]Environment, error) {
	return doSlice[Environment](ctx, r.c, requestOpts{method: "GET", path: "/v1/environments"})
}

// Create creates an environment.
//
// A route can hold a configuration for a name that has no environment yet
// (stored, serving nothing). Creating the name switches it on, so when such a
// route carries a standing `decrypt` or `detokenize` field action and the
// configuration sends somewhere the route does not already send, this answers
// 403 unless the credential holds the action's own permission
// (`transit:decrypt` / `vault:detokenize`). A token issued to a person is
// always refused (`forbidden`); a narrowed OAuth token without the scope gets
// `insufficient_scope`. Nothing is created; do not retry it unchanged. See
// sdk/PARITY.md ("Creating or renaming onto an environment name").
//
// IsDefault true makes the new environment the default, which clears the
// current default's flag, so it needs `environment:update` as well as
// `environment:create`; a key without it gets 403 `forbidden` and nothing is
// created. See sdk/PARITY.md ("Making an environment the default").
func (r *EnvironmentsResource) Create(ctx context.Context, input CreateEnvironmentInput) (*Environment, error) {
	return doUnwrap[Environment](ctx, r.c, requestOpts{method: "POST", path: "/v1/environments", body: input})
}

// Update updates an environment. Renaming onto a name brings it into
// existence, exactly as Create does, and can answer the same 403 (see Create).
// A change that keeps the name never asks.
func (r *EnvironmentsResource) Update(ctx context.Context, envID string, input UpdateEnvironmentInput) (*Environment, error) {
	return doUnwrap[Environment](ctx, r.c, requestOpts{method: "PATCH", path: "/v1/environments/" + encode(envID), body: input})
}

func (r *EnvironmentsResource) Delete(ctx context.Context, envID string) (*DeletedResponse, error) {
	return doUnwrap[DeletedResponse](ctx, r.c, requestOpts{method: "DELETE", path: "/v1/environments/" + encode(envID)})
}
