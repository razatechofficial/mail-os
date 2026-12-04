package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/razatechofficial/mail-os/domain/access"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeacs"
)

// guardRouter mounts routes behind g with p as the request's principal.
func guardRouter(g Guard, p access.Principal) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	api := r.Group("/api/v1", func(c *gin.Context) {
		c.Request = c.Request.WithContext(access.WithPrincipal(c.Request.Context(), p))
	})
	ok := func(c *gin.Context) { c.JSON(200, gin.H{"success": true}) }
	api.GET("/templates", g.Require(access.PermTemplatesRead), ok)
	api.PUT("/tenant/settings", g.Require(access.PermSettingsManage), ok)
	api.POST("/messages/send", g.Require(access.PermMessagesSend), ok)
	api.POST("/events", g.Require(access.PermEventsDispatch), ok)
	return r
}

func send(r *gin.Engine, method, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w
}

func member(sub string) access.Principal {
	return access.Principal{Kind: access.KindUser, Subject: sub, TenantID: tenant, ACR: access.ACRMFA, AuthTime: time.Now()}
}

// TestGuardD12Order: D12 for a console user, through the real ACS client
// on the fake: not enabled 404 (AT-15), not a member 404 (AT-09 style),
// no role 403 naming no permission (DEC-21), the wrong role 403 without a
// challenge (AT-30), allowed, then the operation table; the tenant is
// provisioned only once ACS allowed.
func TestGuardD12Order(t *testing.T) {
	ws := fakeacs.NewWorkspaces(t)
	ten, log := &tenants{}, &auditLog{}
	g := Guard{Workspace: ws.Workspace, Tenants: ten, Audit: log}
	viewer, admin, stranger := uuid.NewString(), uuid.NewString(), uuid.NewString()

	// MailOS not enabled in the workspace (not bound either): 404.
	if w := send(guardRouter(g, member(viewer)), "GET", "/api/v1/templates"); w.Code != http.StatusNotFound || code(w) != "NOT_FOUND" {
		t.Fatalf("not enabled: %d %s", w.Code, w.Body)
	}
	ws.Member(tenant, viewer, workspacerole.Viewer)
	ws.Member(tenant, admin, workspacerole.Admin)
	if w := send(guardRouter(g, member(viewer)), "GET", "/api/v1/templates"); w.Code != 200 {
		t.Fatalf("viewer read: %d %s", w.Code, w.Body)
	}
	// A person ACS does not know in the workspace: 404, never 403.
	if w := send(guardRouter(g, member(stranger)), "GET", "/api/v1/templates"); w.Code != http.StatusNotFound {
		t.Fatalf("not a member: %d %s", w.Code, w.Body)
	}
	// A member without a role: 403 that names no permission.
	ws.Member(tenant, stranger)
	w := send(guardRouter(g, member(stranger)), "GET", "/api/v1/templates")
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "no MailOS role") || strings.Contains(w.Body.String(), "templates") {
		t.Fatalf("no role: %d %s", w.Code, w.Body)
	}
	// The wrong role on a sensitive route, signed in long ago: 403, no
	// challenge (AT-30).
	old := member(viewer)
	old.ACR, old.AuthTime = access.ACRPassword, time.Now().Add(-time.Hour)
	w = send(guardRouter(g, old), "PUT", "/api/v1/tenant/settings")
	if w.Code != http.StatusForbidden || w.Header().Get("WWW-Authenticate") != "" || strings.Contains(w.Body.String(), "settings") {
		t.Fatalf("viewer on a sensitive route: %d %s %q", w.Code, w.Body, w.Header().Get("WWW-Authenticate"))
	}
	// The right role, stale: 401 challenge after the permission.
	stale := member(admin)
	stale.AuthTime = time.Now().Add(-time.Hour)
	if w := send(guardRouter(g, stale), "PUT", "/api/v1/tenant/settings"); w.Code != http.StatusUnauthorized || code(w) != "INSUFFICIENT_USER_AUTHENTICATION" {
		t.Fatalf("stale admin: %d %s", w.Code, w.Body)
	}
	if w := send(guardRouter(g, member(admin)), "PUT", "/api/v1/tenant/settings"); w.Code != 200 {
		t.Fatalf("fresh admin: %d %s", w.Code, w.Body)
	}
	if len(ten.ensured) == 0 {
		t.Fatal("tenant never provisioned")
	}
	for _, r := range []string{"not_enabled", "not_in_workspace", "no_role", "permission"} {
		if !contains(log.reasons, r) {
			t.Errorf("refusal %q not audited: %v", r, log.reasons)
		}
	}
}

// TestGuardNextRequest: a role removed, or MailOS disabled for the
// workspace, takes effect on the next request (AT-21, AT-15 unit part);
// the tenant is never provisioned for a refused request.
func TestGuardNextRequest(t *testing.T) {
	ws := fakeacs.NewWorkspaces(t)
	g := Guard{Workspace: ws.Workspace}
	sub := uuid.NewString()
	ws.Member(tenant, sub, workspacerole.Operator)
	r := guardRouter(g, member(sub))
	if w := send(r, "POST", "/api/v1/messages/send"); w.Code != 200 {
		t.Fatalf("operator send: %d %s", w.Code, w.Body)
	}
	ws.ACS.SetRoles(tenant, sub)
	if w := send(r, "POST", "/api/v1/messages/send"); w.Code != http.StatusForbidden {
		t.Fatalf("role removed: %d %s", w.Code, w.Body)
	}
	ws.ACS.SetRoles(tenant, sub, workspacerole.Operator)
	ws.ACS.Disable(tenant, fakeacs.Product)
	if w := send(r, "POST", "/api/v1/messages/send"); w.Code != http.StatusNotFound {
		t.Fatalf("disabled: %d %s", w.Code, w.Body)
	}
}

// TestGuardFailsClosed: ACS down, no ACS configured, or ACS refusing
// MailOS's own request: 503 with Retry-After, never an allow, never a
// fallback to roles (AT-22).
func TestGuardFailsClosed(t *testing.T) {
	ws := fakeacs.NewWorkspaces(t)
	sub := uuid.NewString()
	ws.Member(tenant, sub, workspacerole.Admin)
	p := member(sub)

	ws.ACS.SetUnavailable(true)
	w := send(guardRouter(Guard{Workspace: ws.Workspace}, p), "GET", "/api/v1/templates")
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
		t.Fatalf("ACS down: %d %q", w.Code, w.Header().Get("Retry-After"))
	}
	ws.ACS.SetUnavailable(false)
	if w := send(guardRouter(Guard{}, p), "GET", "/api/v1/templates"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("no ACS: %d", w.Code)
	}
	refused := &fakeacs.Static{Err: &acs.RefusedError{Reason: "GRANT_DENIED"}}
	if w := send(guardRouter(Guard{Workspace: refused}, p), "GET", "/api/v1/templates"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("ACS refusing MailOS: %d", w.Code)
	}
	wrapped := &fakeacs.Static{Err: errors.Join(acs.ErrNotEnabled, acs.ErrNotBound)}
	if w := send(guardRouter(Guard{Workspace: wrapped}, p), "GET", "/api/v1/templates"); w.Code != http.StatusNotFound {
		t.Fatalf("not bound: %d", w.Code)
	}
}

// failingWorkspace fails the test if anything asks it.
type failingWorkspace struct{ t *testing.T }

func (f failingWorkspace) DecideEach(context.Context, string, string, []workspacerole.Permission) ([]bool, error) {
	f.t.Error("ACS was asked")
	return nil, errors.New("asked")
}

// TestServicesNeverAskACS: services, spa users and platform accounts are
// the application registry's; ACS is never asked for them (MailOS §5.1).
func TestServicesNeverAskACS(t *testing.T) {
	g := Guard{Workspace: failingWorkspace{t}}
	svc := access.Principal{Kind: access.KindService, ClientID: "mailos-iam", TenantID: tenant}
	if w := send(guardRouter(g, svc), "POST", "/api/v1/events"); w.Code != 200 {
		t.Fatalf("service event: %d %s", w.Code, w.Body)
	}
	if w := send(guardRouter(g, svc), "GET", "/api/v1/templates"); w.Code != http.StatusForbidden {
		t.Fatalf("service read: %d", w.Code)
	}
	spa := access.Principal{Kind: access.KindUser, Subject: uuid.NewString(), TenantID: tenant, SelfService: true}
	if w := send(guardRouter(g, spa), "POST", "/api/v1/messages/send"); w.Code != http.StatusForbidden {
		t.Fatalf("spa send: %d", w.Code)
	}
	platform := access.Principal{Kind: access.KindPlatform, Subject: uuid.NewString()}
	if w := send(guardRouter(g, platform), "GET", "/api/v1/templates"); w.Code != http.StatusForbidden {
		t.Fatalf("platform read: %d", w.Code)
	}
}

// TestGuardAsksOnce: access and the route's permission in one CheckBulk.
func TestGuardAsksOnce(t *testing.T) {
	s := fakeacs.Holding(workspacerole.Viewer)
	if w := send(guardRouter(Guard{Workspace: s}, member(uuid.NewString())), "GET", "/api/v1/templates"); w.Code != 200 {
		t.Fatalf("viewer: %d", w.Code)
	}
	asked := s.Asked()
	if len(asked) != 1 || len(asked[0]) != 2 || asked[0][0] != workspacerole.Access || asked[0][1] != workspacerole.TemplatesRead {
		t.Fatalf("asked %v", asked)
	}
}

// A route several permissions reach keeps its first permission's class:
// GET /me for a workspace administrator holding only manage_roles is a
// read, not a sensitive operation, so an hour-old sign-in reads it.
func TestRequireAnyKeepsTheRouteClass(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	p := member(uuid.NewString())
	p.AuthTime = time.Now().Add(-time.Hour)
	api := r.Group("/api/v1", func(c *gin.Context) {
		c.Request = c.Request.WithContext(access.WithPrincipal(c.Request.Context(), p))
	})
	g := Guard{Workspace: &fakeacs.Static{Manager: true}}
	ok := func(c *gin.Context) { c.JSON(200, gin.H{"success": true}) }
	api.GET("/me", g.RequireAny(access.PermTemplatesRead, access.PermRolesManage), ok)
	api.PUT("/roles/assignments", g.Require(access.PermRolesManage), ok)
	if w := send(r, "GET", "/api/v1/me"); w.Code != 200 {
		t.Fatalf("manage_roles only, /me: %d %s", w.Code, w.Body)
	}
	if w := send(r, "PUT", "/api/v1/roles/assignments"); w.Code != http.StatusUnauthorized {
		t.Fatalf("stale role change: %d %s", w.Code, w.Body)
	}
}
