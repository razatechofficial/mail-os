//go:build e2e

package access

import (
	"net/http"
	"strings"
	"testing"

	"github.com/razatechofficial/mail-os/e2e/harness"
)

// The tenant plane is decided in ACS on every request (IAM ADR 0001 2b):
// the token's roles claim means nothing; a role removed in ACS is denied
// on the next request (AT-21); MailOS disabled for the workspace is 404 on
// the next request (AT-15); ACS unable to answer is 503 with Retry-After,
// never an allow (AT-22). Each case has a workspace of its own, so the
// other packages sharing the fake ACS are never affected.
func TestWorkspaceDecidedInACS(t *testing.T) {
	t.Run("roles claim ignored", func(t *testing.T) {
		tenant := harness.NewID()
		c := fx.As(t, harness.User{Tenant: tenant, Extra: map[string]any{"roles": []string{admin}}})
		res := c.ExpectError(t, http.StatusForbidden, "FORBIDDEN", http.MethodGet, "/api/v1/templates", nil)
		if strings.Contains(res.String(), "templates:read") {
			t.Errorf("the refusal names the permission: %s", res)
		}
	})

	t.Run("role removed (AT-21)", func(t *testing.T) {
		tenant, sub := harness.NewID(), harness.NewID()
		c := fx.As(t, harness.User{Tenant: tenant, Subject: sub, Roles: []string{operator}})
		c.Expect(t, http.StatusOK, http.MethodGet, "/api/v1/contacts", nil)
		fx.Env.ACS(t, map[string]any{"op": "roles", "tenant": tenant, "user": sub, "roles": []string{viewer}})
		// The same token, the next request: ACS decides.
		c.ExpectError(t, http.StatusForbidden, "FORBIDDEN", http.MethodPost, "/api/v1/contacts", map[string]any{"email": "x@" + harness.EmailDomain})
		fx.Env.ACS(t, map[string]any{"op": "roles", "tenant": tenant, "user": sub, "roles": []string{}})
		res := c.ExpectError(t, http.StatusForbidden, "FORBIDDEN", http.MethodGet, "/api/v1/contacts", nil)
		if !strings.Contains(res.Envelope().Error.Message, "no MailOS role") {
			t.Errorf("no-role message: %s", res)
		}
	})

	t.Run("disabled (AT-15)", func(t *testing.T) {
		tenant := harness.NewID()
		c := fx.As(t, harness.User{Tenant: tenant, Roles: []string{admin}})
		c.Expect(t, http.StatusOK, http.MethodGet, "/api/v1/templates", nil)
		fx.Env.ACS(t, map[string]any{"op": "disable", "tenant": tenant, "product": fx.Env.ConsoleApplication})
		c.ExpectError(t, http.StatusNotFound, "NOT_FOUND", http.MethodGet, "/api/v1/templates", nil)
		c.ExpectError(t, http.StatusNotFound, "NOT_FOUND", http.MethodPut, "/api/v1/tenant/settings", map[string]any{"message_retention_days": -1})
	})

	t.Run("not a member", func(t *testing.T) {
		tenant := harness.NewID()
		fx.As(t, harness.User{Tenant: tenant, Roles: []string{viewer}})
		sub := harness.NewID()
		c := fx.As(t, harness.User{Tenant: tenant, Subject: sub, Roles: []string{admin}})
		fx.Env.ACS(t, map[string]any{"op": "unmember", "tenant": tenant, "user": sub})
		c.ExpectError(t, http.StatusNotFound, "NOT_FOUND", http.MethodGet, "/api/v1/templates", nil)
	})

	t.Run("ACS down (AT-22)", func(t *testing.T) {
		tenant := harness.NewID()
		c := fx.As(t, harness.User{Tenant: tenant, Roles: []string{admin}})
		c.Expect(t, http.StatusOK, http.MethodGet, "/api/v1/templates", nil)
		fx.Env.ACS(t, map[string]any{"op": "down", "tenant": tenant})
		t.Cleanup(func() { fx.Env.ACS(t, map[string]any{"op": "up", "tenant": tenant}) })
		for _, r := range []struct{ method, path string }{
			{http.MethodGet, "/api/v1/templates"}, {http.MethodGet, "/api/v1/me"}, {http.MethodPost, "/api/v1/messages/send"},
		} {
			res := c.ExpectError(t, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", r.method, r.path, map[string]any{})
			if res.Header.Get("Retry-After") == "" {
				t.Errorf("%s %s: no Retry-After", r.method, r.path)
			}
		}
	})

	t.Run("me", func(t *testing.T) {
		tenant := harness.NewID()
		c := fx.As(t, harness.User{Tenant: tenant, Roles: []string{editor}})
		me := c.Expect(t, http.StatusOK, http.MethodGet, "/api/v1/me", nil).JSON()
		data, _ := me["data"].(map[string]any)
		caps, _ := data["capabilities"].([]any)
		rels, _ := data["relations"].([]any)
		has := func(list []any, s string) bool {
			for _, v := range list {
				if v == s {
					return true
				}
			}
			return false
		}
		if !has(caps, "templates_edit") || has(caps, "templates_publish") || !has(rels, "template_editor") || data["roles"] != nil {
			t.Fatalf("me: %v", data)
		}
	})
}
