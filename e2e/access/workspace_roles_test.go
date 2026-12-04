//go:build e2e

package access

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/razatechofficial/mail-os/e2e/harness"
)

// The role-assignment API (MP7, DEC-20): a workspace administrator assigns
// a MailOS role in ACS and the person's next request is allowed; removing
// it denies the next request (AT-21); never one's own roles, only members,
// a fresh sign-in, and four eyes when the workspace asks for it.
func TestWorkspaceRoleAssignment(t *testing.T) {
	tenant := harness.NewID()
	as := func(u harness.User) *harness.Client {
		u.Tenant = tenant
		return fx.As(t, u)
	}
	adminSub, admin2Sub, personSub := harness.NewID(), harness.NewID(), harness.NewID()
	// IAM administrators of the workspace holding no MailOS role: they
	// assign roles (manage_roles) and see nothing else.
	wsAdmin := as(harness.User{Subject: adminSub, TenantRole: "admin", Roles: []string{}})
	wsAdmin2 := as(harness.User{Subject: admin2Sub, TenantRole: "admin", Roles: []string{}})
	person := as(harness.User{Subject: personSub, Roles: []string{}})

	wsAdmin.ExpectError(t, http.StatusForbidden, "FORBIDDEN", http.MethodGet, "/api/v1/templates", nil)
	me := wsAdmin.Expect(t, http.StatusOK, http.MethodGet, "/api/v1/me", nil).String()
	if !strings.Contains(me, `"manage_roles"`) || strings.Contains(me, `"templates_read"`) {
		t.Fatalf("an IAM administrator's capabilities: %s", me)
	}
	person.ExpectError(t, http.StatusForbidden, "FORBIDDEN", http.MethodGet, "/api/v1/contacts", nil)

	grant := map[string]any{"subject": map[string]any{"type": "user", "id": personSub}, "role": "operator"}
	// A stale sign-in is challenged (tenant-sensitive), before anything changes.
	stale := as(harness.User{Subject: adminSub, TenantRole: "admin", AuthAge: 10 * time.Minute})
	stale.ExpectError(t, http.StatusUnauthorized, insufficient, http.MethodPut, "/api/v1/roles/assignments", grant)
	wsAdmin.Expect(t, http.StatusOK, http.MethodPut, "/api/v1/roles/assignments", grant)
	// The same token, the next request: allowed (AT-21).
	person.Expect(t, http.StatusOK, http.MethodGet, "/api/v1/contacts", nil)
	list := wsAdmin.Expect(t, http.StatusOK, http.MethodGet, "/api/v1/roles/assignments", nil).String()
	if !strings.Contains(list, personSub) || !strings.Contains(list, `"operator"`) {
		t.Fatalf("assignments: %s", list)
	}
	wsAdmin.Expect(t, http.StatusOK, http.MethodDelete, "/api/v1/roles/assignments", grant)
	person.ExpectError(t, http.StatusForbidden, "FORBIDDEN", http.MethodGet, "/api/v1/contacts", nil)

	// Never one's own roles; only members; only the workspace's administrators.
	self := map[string]any{"subject": map[string]any{"type": "user", "id": adminSub}, "role": "admin"}
	wsAdmin.ExpectError(t, http.StatusForbidden, "CANNOT_SELF_ASSIGN", http.MethodPut, "/api/v1/roles/assignments", self)
	stranger := map[string]any{"subject": map[string]any{"type": "user", "id": harness.NewID()}, "role": "viewer"}
	wsAdmin.ExpectError(t, http.StatusUnprocessableEntity, "VALIDATION", http.MethodPut, "/api/v1/roles/assignments", stranger)
	mailosAdmin := as(harness.User{Roles: []string{admin}})
	mailosAdmin.ExpectError(t, http.StatusForbidden, "FORBIDDEN", http.MethodPut, "/api/v1/roles/assignments", grant)
	mailosAdmin.Expect(t, http.StatusOK, http.MethodGet, "/api/v1/roles/assignments", nil)

	// Four eyes: the change waits for a second administrator.
	mailosAdmin.Expect(t, http.StatusOK, http.MethodPut, "/api/v1/tenant/settings", map[string]any{"four_eyes_roles": true})
	pending := wsAdmin.Expect(t, http.StatusAccepted, http.MethodPut, "/api/v1/roles/assignments", grant).Data()
	req, _ := pending["request"].(map[string]any)
	id, _ := req["id"].(string)
	if pending["status"] != "pending" || id == "" {
		t.Fatalf("pending: %v", pending)
	}
	person.ExpectError(t, http.StatusForbidden, "FORBIDDEN", http.MethodGet, "/api/v1/contacts", nil)
	wsAdmin.ExpectError(t, http.StatusForbidden, "FOUR_EYES_REQUIRED", http.MethodPost, "/api/v1/roles/requests/"+id+"/approve", nil)
	wsAdmin2.Expect(t, http.StatusOK, http.MethodPost, "/api/v1/roles/requests/"+id+"/approve", nil)
	person.Expect(t, http.StatusOK, http.MethodGet, "/api/v1/contacts", nil)
	wsAdmin2.ExpectError(t, http.StatusConflict, "CONFLICT", http.MethodPost, "/api/v1/roles/requests/"+id+"/approve", nil)

	harness.Eventually(t, "the role changes in the audit log", 10*time.Second, func() bool {
		log := mailosAdmin.Expect(t, http.StatusOK, http.MethodGet, "/api/v1/analytics/audit-logs?resource=workspace_role&limit=100", nil).String()
		return strings.Contains(log, "workspace_role.granted") && strings.Contains(log, "workspace_role.revoked") &&
			strings.Contains(log, "workspace_role.requested")
	})
}
