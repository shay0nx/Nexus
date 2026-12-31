package protocol

import (
	"context"
	"reflect"
	"testing"
)

func TestLoadRoleTokensFromEnvAndOverrides(t *testing.T) {
	t.Setenv(EnvNodeToken, "")
	t.Setenv(EnvClientToken, "")
	t.Setenv(EnvAdminToken, "")

	rt := LoadRoleTokensFromEnv()
	if !rt.UsingFallbacks() {
		t.Fatalf("expected UsingFallbacks()=true when env vars unset")
	}
	if rt.Node != FallbackNodeToken || rt.Client != FallbackClientToken || rt.Admin != FallbackAdminToken {
		t.Fatalf("unexpected fallback tokens: %+v", rt)
	}
	wantFallbacks := []string{RoleNode, RoleClient, RoleAdmin}
	if !reflect.DeepEqual(rt.FallbackRoles, wantFallbacks) {
		t.Fatalf("FallbackRoles = %v, want %v", rt.FallbackRoles, wantFallbacks)
	}

	overridden := rt.WithOverrides("custom-node", "", "custom-admin")
	if overridden.Node != "custom-node" || overridden.Client != FallbackClientToken || overridden.Admin != "custom-admin" {
		t.Fatalf("unexpected overridden tokens: %+v", overridden)
	}
	if !reflect.DeepEqual(overridden.FallbackRoles, []string{RoleClient}) {
		t.Fatalf("FallbackRoles after override = %v, want [client]", overridden.FallbackRoles)
	}

	t.Setenv(EnvNodeToken, "env-node")
	t.Setenv(EnvClientToken, "env-client")
	t.Setenv(EnvAdminToken, "env-admin")
	fromEnv := LoadRoleTokensFromEnv()
	if fromEnv.UsingFallbacks() {
		t.Fatalf("expected UsingFallbacks()=false when all env vars set, got %v", fromEnv.FallbackRoles)
	}
	if fromEnv.Node != "env-node" || fromEnv.Client != "env-client" || fromEnv.Admin != "env-admin" {
		t.Fatalf("unexpected env tokens: %+v", fromEnv)
	}
}

func TestParseBearerToken(t *testing.T) {
	cases := []struct {
		header string
		want   string
		ok     bool
	}{
		{"Bearer secret-123", "secret-123", true},
		{"bearer secret-123", "secret-123", true},
		{"Bearer   spaced  ", "spaced", true},
		{"Bearer ", "", false},
		{"Basic abc", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, ok := ParseBearerToken(tc.header)
		if ok != tc.ok || got != tc.want {
			t.Errorf("ParseBearerToken(%q) = (%q, %v), want (%q, %v)", tc.header, got, ok, tc.want, tc.ok)
		}
	}
}

func TestResolveRoleAndContextHelpers(t *testing.T) {
	rt := NewRoleTokens("tok-node", "tok-client", "tok-admin")

	if role, ok := rt.ResolveRole("tok-node"); !ok || role != RoleNode {
		t.Fatalf("ResolveRole(node) = (%q, %v)", role, ok)
	}
	if role, ok := rt.ResolveRole("tok-client"); !ok || role != RoleClient {
		t.Fatalf("ResolveRole(client) = (%q, %v)", role, ok)
	}
	if role, ok := rt.ResolveRole("tok-admin"); !ok || role != RoleAdmin {
		t.Fatalf("ResolveRole(admin) = (%q, %v)", role, ok)
	}
	if role, ok := rt.ResolveRole("wrong"); ok || role != "" {
		t.Fatalf("ResolveRole(wrong) = (%q, %v), want empty/false", role, ok)
	}

	ctx := ContextWithRole(context.Background(), RoleClient)
	if RoleFromContext(ctx) != RoleClient {
		t.Fatalf("RoleFromContext = %q, want %q", RoleFromContext(ctx), RoleClient)
	}
	if !HasAnyRole(ctx, RoleNode, RoleClient) {
		t.Fatalf("expected HasAnyRole(node, client) = true")
	}
	if HasAnyRole(ctx, RoleNode, RoleAdmin) {
		t.Fatalf("expected HasAnyRole(node, admin) = false")
	}
	if RoleFromContext(context.Background()) != "" {
		t.Fatalf("expected empty role from bare context")
	}
}
