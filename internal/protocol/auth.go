// [SADP: Zero-Trust RBAC & Decorator Middleware] - Enforces least-privilege role separation (node / client / admin) via constant-time bearer token verification without hardcoding secrets.
package protocol

import (
	"context"
	"crypto/subtle"
	"os"
	"strings"
)

const (
	// RoleNode represents a Storage Node worker (register, heartbeat, replicate, chunk CRUD).
	RoleNode = "node"
	// RoleClient represents an end-user Client CLI or Web UI (allocate, commit, file lookup, chunk PUT/GET).
	RoleClient = "client"
	// RoleAdmin represents a Dashboard / Log Analytics operator (logs, node chunks, node inventory).
	RoleAdmin = "admin"
	// RoleShare represents a short-lived read-only Storage Node chunk fetch grant minted by Coordinator for a valid share token.
	RoleShare = "share"

	// HeaderShareToken carries the per-share secret on GET /shares/{shareId} (never the file decryption key).
	HeaderShareToken = "X-Share-Token"
)

const (
	// EnvNodeToken is the environment variable supplying the bearer token for RoleNode.
	EnvNodeToken = "NEXUS_NODE_TOKEN"
	// EnvClientToken is the environment variable supplying the bearer token for RoleClient.
	EnvClientToken = "NEXUS_CLIENT_TOKEN"
	// EnvAdminToken is the environment variable supplying the bearer token for RoleAdmin.
	EnvAdminToken = "NEXUS_ADMIN_TOKEN"

	// Local-demo fallback tokens used only when the corresponding env var / CLI flag is unset.
	// Production deployments must always supply strong random tokens via environment variables.
	FallbackNodeToken   = "nexus-demo-node-token"
	FallbackClientToken = "nexus-demo-client-token"
	FallbackAdminToken  = "nexus-demo-admin-token"
)

// RoleTokens holds the configured bearer tokens for each RBAC role and records
// which roles fell back to local-demo defaults so startups can emit a warning.
type RoleTokens struct {
	Node          string
	Client        string
	Admin         string
	FallbackRoles []string
}

// NewRoleTokens constructs a RoleTokens registry from explicit token strings (no fallbacks).
func NewRoleTokens(nodeToken, clientToken, adminToken string) RoleTokens {
	return RoleTokens{
		Node:   strings.TrimSpace(nodeToken),
		Client: strings.TrimSpace(clientToken),
		Admin:  strings.TrimSpace(adminToken),
	}
}

// LoadRoleTokensFromEnv reads NEXUS_NODE_TOKEN, NEXUS_CLIENT_TOKEN, and NEXUS_ADMIN_TOKEN
// from the process environment, substituting documented local-demo fallbacks when unset.
func LoadRoleTokensFromEnv() RoleTokens {
	var rt RoleTokens

	if v := strings.TrimSpace(os.Getenv(EnvNodeToken)); v != "" {
		rt.Node = v
	} else {
		rt.Node = FallbackNodeToken
		rt.FallbackRoles = append(rt.FallbackRoles, RoleNode)
	}

	if v := strings.TrimSpace(os.Getenv(EnvClientToken)); v != "" {
		rt.Client = v
	} else {
		rt.Client = FallbackClientToken
		rt.FallbackRoles = append(rt.FallbackRoles, RoleClient)
	}

	if v := strings.TrimSpace(os.Getenv(EnvAdminToken)); v != "" {
		rt.Admin = v
	} else {
		rt.Admin = FallbackAdminToken
		rt.FallbackRoles = append(rt.FallbackRoles, RoleAdmin)
	}

	return rt
}

// WithOverrides replaces any non-empty role token and removes overridden roles from FallbackRoles.
func (rt RoleTokens) WithOverrides(nodeToken, clientToken, adminToken string) RoleTokens {
	overridden := make(map[string]struct{}, 3)
	if v := strings.TrimSpace(nodeToken); v != "" {
		rt.Node = v
		overridden[RoleNode] = struct{}{}
	}
	if v := strings.TrimSpace(clientToken); v != "" {
		rt.Client = v
		overridden[RoleClient] = struct{}{}
	}
	if v := strings.TrimSpace(adminToken); v != "" {
		rt.Admin = v
		overridden[RoleAdmin] = struct{}{}
	}
	if len(overridden) > 0 && len(rt.FallbackRoles) > 0 {
		filtered := make([]string, 0, len(rt.FallbackRoles))
		for _, r := range rt.FallbackRoles {
			if _, ok := overridden[r]; !ok {
				filtered = append(filtered, r)
			}
		}
		rt.FallbackRoles = filtered
	}
	return rt
}

// IsEmpty reports whether no role tokens are configured at all.
func (rt RoleTokens) IsEmpty() bool {
	return rt.Node == "" && rt.Client == "" && rt.Admin == ""
}

// UsingFallbacks reports whether at least one role is using its local-demo fallback token.
func (rt RoleTokens) UsingFallbacks() bool {
	return len(rt.FallbackRoles) > 0
}

// ConstantTimeTokenEqual compares two bearer tokens in constant time, returning false if either is empty.
func ConstantTimeTokenEqual(provided, expected string) bool {
	if provided == "" || expected == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

// ResolveRoles evaluates token against all configured role tokens using constant-time
// comparison without short-circuiting, returning matched roles in deterministic order.
func (rt RoleTokens) ResolveRoles(token string) []string {
	if token == "" {
		return nil
	}
	nodeMatch := ConstantTimeTokenEqual(token, rt.Node)
	clientMatch := ConstantTimeTokenEqual(token, rt.Client)
	adminMatch := ConstantTimeTokenEqual(token, rt.Admin)

	var roles []string
	if nodeMatch {
		roles = append(roles, RoleNode)
	}
	if clientMatch {
		roles = append(roles, RoleClient)
	}
	if adminMatch {
		roles = append(roles, RoleAdmin)
	}
	return roles
}

// ResolveRole resolves token to its primary matched role, if any.
func (rt RoleTokens) ResolveRole(token string) (string, bool) {
	roles := rt.ResolveRoles(token)
	if len(roles) == 0 {
		return "", false
	}
	return roles[0], true
}

// ParseBearerToken extracts the bearer token from an HTTP Authorization header.
func ParseBearerToken(authHeader string) (string, bool) {
	if len(authHeader) <= 7 || !strings.EqualFold(authHeader[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(authHeader[7:])
	if tok == "" {
		return "", false
	}
	return tok, true
}

type roleContextKey struct{}

// ContextWithRole attaches a single authenticated RBAC role to ctx.
func ContextWithRole(ctx context.Context, role string) context.Context {
	role = strings.TrimSpace(role)
	if role == "" {
		return ctx
	}
	return ContextWithRoles(ctx, []string{role})
}

// ContextWithRoles attaches one or more authenticated RBAC roles to ctx.
func ContextWithRoles(ctx context.Context, roles []string) context.Context {
	if len(roles) == 0 {
		return ctx
	}
	cp := make([]string, len(roles))
	copy(cp, roles)
	return context.WithValue(ctx, roleContextKey{}, cp)
}

// RolesFromContext retrieves all authenticated RBAC roles attached to ctx.
func RolesFromContext(ctx context.Context) []string {
	if ctx == nil {
		return nil
	}
	roles, _ := ctx.Value(roleContextKey{}).([]string)
	if len(roles) == 0 {
		return nil
	}
	cp := make([]string, len(roles))
	copy(cp, roles)
	return cp
}

// RoleFromContext returns the primary authenticated RBAC role from ctx, or "" if unauthenticated.
func RoleFromContext(ctx context.Context) string {
	roles := RolesFromContext(ctx)
	if len(roles) == 0 {
		return ""
	}
	return roles[0]
}

// HasAnyRole reports whether ctx carries at least one of the allowed RBAC roles.
func HasAnyRole(ctx context.Context, allowed ...string) bool {
	roles := RolesFromContext(ctx)
	if len(roles) == 0 || len(allowed) == 0 {
		return false
	}
	for _, have := range roles {
		for _, want := range allowed {
			if have == want {
				return true
			}
		}
	}
	return false
}
