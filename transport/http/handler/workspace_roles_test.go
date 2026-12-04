package handler

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/razatechofficial/mail-os/application/workspaceroles"
	"github.com/razatechofficial/mail-os/domain/access"
	domaintenant "github.com/razatechofficial/mail-os/domain/tenant"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeacs"
	"github.com/razatechofficial/mail-os/transport/http/middleware"
)

type noRequests struct{}

func (noRequests) Create(context.Context, workspaceroles.Request) error { return nil }
func (noRequests) Get(context.Context, string, string) (workspaceroles.Request, error) {
	return workspaceroles.Request{}, workspaceroles.ErrNoRequest
}
func (noRequests) Pending(context.Context, string, time.Time) ([]workspaceroles.Request, error) {
	return nil, nil
}
func (noRequests) Decide(context.Context, string, string, string, string, time.Time) error {
	return workspaceroles.ErrNotPending
}

type noFourEyes struct{}

func (noFourEyes) Settings(context.Context, string) (domaintenant.Settings, error) {
	return domaintenant.Settings{}, nil
}

type nopChange struct{}

func (nopChange) Change(context.Context, string, string, string, any, any, map[string]any) error { return nil }

// rolesRouter serves the role-assignment API behind the real guard on an
// in-memory ACS, as sub, signed in authAge ago.
func rolesRouter(ws *fakeacs.Workspaces, sub string, authAge time.Duration) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	api := r.Group("/api/v1", func(c *gin.Context) {
		p := access.Principal{Kind: access.KindUser, Subject: sub, TenantID: testTenant, ACR: access.ACRMFA, AuthTime: time.Now().Add(-authAge)}
		c.Request = c.Request.WithContext(access.WithPrincipal(c.Request.Context(), p))
	})
	svc := workspaceroles.NewService(ws.Workspace, noRequests{}, noFourEyes{}, nopChange{})
	NewWorkspaceRolesHandler(svc).Mount(api, middleware.Guard{Workspace: ws.Workspace})
	return r
}

// Only the workspace's administrators (manage_roles) change roles, with a
// fresh sign-in (RFC 9470 401 otherwise); a MailOS administrator who is
// not one may read them (roles_view) but not change them; a change is in
// ACS on the next request (AT-21).
func TestWorkspaceRolesAPI(t *testing.T) {
	ws := fakeacs.NewWorkspaces(t)
	iamAdmin, mailosAdmin, person := uuid.NewString(), uuid.NewString(), uuid.NewString()
	ws.Administrator(testTenant, iamAdmin)
	ws.Member(testTenant, mailosAdmin, workspacerole.Admin)
	ws.Member(testTenant, person)
	body := map[string]any{"subject": map[string]any{"type": "user", "id": person}, "role": "operator"}

	if w := do(rolesRouter(ws, mailosAdmin, time.Minute), http.MethodPut, "/api/v1/roles/assignments", body); w.Code != http.StatusForbidden ||
		w.Header().Get("WWW-Authenticate") != "" || strings.Contains(w.Body.String(), "manage_roles") {
		t.Fatalf("MailOS admin assigning: %d %s", w.Code, w.Body)
	}
	if w := do(rolesRouter(ws, mailosAdmin, time.Minute), http.MethodGet, "/api/v1/roles/assignments", nil); w.Code != http.StatusOK {
		t.Fatalf("MailOS admin reading: %d %s", w.Code, w.Body)
	}
	if w := do(rolesRouter(ws, person, time.Minute), http.MethodGet, "/api/v1/roles/assignments", nil); w.Code != http.StatusForbidden {
		t.Fatalf("no role reading: %d %s", w.Code, w.Body)
	}
	if w := do(rolesRouter(ws, iamAdmin, time.Hour), http.MethodPut, "/api/v1/roles/assignments", body); w.Code != http.StatusUnauthorized ||
		!strings.Contains(w.Header().Get("WWW-Authenticate"), "insufficient_user_authentication") {
		t.Fatalf("stale administrator: %d %s", w.Code, w.Body)
	}
	if w := do(rolesRouter(ws, iamAdmin, time.Minute), http.MethodPut, "/api/v1/roles/assignments", body); w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), `"applied"`) {
		t.Fatalf("assign: %d %s", w.Code, w.Body)
	}
	// The person's next request is decided with the role.
	got, err := ws.Workspace.DecideEach(context.Background(), testTenant, person, []workspacerole.Permission{workspacerole.MessagesSend})
	if err != nil || !got[0] {
		t.Fatalf("assigned role not in ACS: %v %v", got, err)
	}
	self := map[string]any{"subject": map[string]any{"type": "user", "id": iamAdmin}, "role": "admin"}
	if w := do(rolesRouter(ws, iamAdmin, time.Minute), http.MethodPut, "/api/v1/roles/assignments", self); w.Code != http.StatusForbidden ||
		!strings.Contains(w.Body.String(), "CANNOT_SELF_ASSIGN") {
		t.Fatalf("self-assign: %d %s", w.Code, w.Body)
	}
	if w := do(rolesRouter(ws, iamAdmin, time.Minute), http.MethodDelete, "/api/v1/roles/assignments", body); w.Code != http.StatusOK {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	got, _ = ws.Workspace.DecideEach(context.Background(), testTenant, person, []workspacerole.Permission{workspacerole.Access})
	if got[0] {
		t.Fatal("removed role still allows")
	}
}
