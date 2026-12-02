package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/razatechofficial/mail-os/application/applications/appstest"
	"github.com/razatechofficial/mail-os/domain/access"
	domainapp "github.com/razatechofficial/mail-os/domain/application"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/dpop"
	"github.com/razatechofficial/mail-os/infrastructure/jwt"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeacs"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeiam"
	"github.com/razatechofficial/mail-os/pkg/stepup"
)

const tenant = "6f1c3c3e-6a38-4a8f-9a59-2b9d3b6a8a10"

type tenants struct{ ensured []string }

func (t *tenants) Ensure(_ context.Context, id string) error {
	t.ensured = append(t.ensured, id)
	return nil
}

type auditLog struct {
	actions []string
	reasons []string
}

func (a *auditLog) Append(_ context.Context, _, _, action string, meta map[string]any) error {
	a.actions = append(a.actions, action)
	r, _ := meta["reason"].(string)
	a.reasons = append(a.reasons, r)
	return nil
}

// spaApp is a browser application of the tenant.
func spaApp() domainapp.Application {
	a := appstest.Server("portal-web", tenant, "verify-email")
	a.Kind, a.System = domainapp.KindSPA, false
	return a
}

type noReplay struct{}

func (noReplay) ClaimOnce(context.Context, string, time.Duration) (bool, error) { return true, nil }

// world is a tenant API behind the real authentication and guard, with
// the tenant plane in an in-memory ACS.
type world struct {
	iam *fakeiam.IAM
	r   *gin.Engine
	ten *tenants
	log *auditLog
	ws  *fakeacs.Workspaces
}

// user mints a console user's token for a new member of the tenant
// holding roles in ACS (the token carries none).
func (w *world) user(u fakeiam.User, roles ...workspacerole.Role) string {
	if u.Subject == "" {
		u.Subject = uuid.NewString()
	}
	if u.Tenant == "" {
		u.Tenant = tenant
	}
	w.ws.Member(u.Tenant, u.Subject, roles...)
	return w.iam.UserToken(u)
}

func newWorld(t *testing.T) *world {
	t.Helper()
	gin.SetMode(gin.TestMode)
	iam, _ := fakeiam.NewServer(t)
	ten, log := &tenants{}, &auditLog{}
	ws := fakeacs.NewWorkspaces(t)
	auth := &Auth{
		Verifier: jwt.NewVerifier(jwt.Config{Issuer: iam.Issuer, Audience: "mailos", ConsoleAudience: fakeiam.ConsoleAudience,
			ConsoleClientID: fakeiam.ConsoleClient}),
		DPoP:    dpop.NewVerifier(noReplay{}, time.Minute),
		Tenants: ten, Audit: log,
		Apps: appstest.New(appstest.Server("mailos-iam", tenant, "iam.*"), appstest.Server("core-banking", tenant, "bank.*"), spaApp()),
	}
	g := Guard{Workspace: ws.Workspace, Tenants: ten, Audit: log}
	r := gin.New()
	api := r.Group("/api/v1", RequestID(), auth.Required())
	ok := func(c *gin.Context) { c.JSON(200, gin.H{"success": true}) }
	api.GET("/templates", g.Require(access.PermTemplatesRead), ok)
	api.POST("/templates/:id/publish", g.Require(access.PermTemplatesPublish), ok)
	api.POST("/messages/send", g.Require(access.PermMessagesSend), func(c *gin.Context) {
		p := PrincipalFrom(c)
		c.JSON(200, gin.H{"tenant": p.TenantID, "application_id": p.ApplicationID})
	})
	api.POST("/messages/self", g.Require(access.PermMessagesSendSelf), ok)
	return &world{iam: iam, r: r, ten: ten, log: log, ws: ws}
}

func call(r *gin.Engine, method, path, token string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	r.ServeHTTP(w, req)
	return w
}

func code(w *httptest.ResponseRecorder) string {
	var b struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &b)
	return b.Error.Code
}

func TestAuthentication(t *testing.T) {
	wo := newWorld(t)
	iam, r, ten, log := wo.iam, wo.r, wo.ten, wo.log
	if w := call(r, "GET", "/api/v1/templates", ""); w.Code != 401 || !strings.Contains(w.Body.String(), MissingTokenMessage) {
		t.Fatalf("no token: %d %s", w.Code, w.Body)
	}
	forged := iam.Sign(iam.Unpublished, "at+jwt", map[string]any{"iss": iam.Issuer, "sub": "u", "aud": "mailos", "tid": tenant,
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "roles": []string{"mailos_admin"}})
	if w := call(r, "GET", "/api/v1/templates", forged); w.Code != 401 || w.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("forged token: %d", w.Code)
	}
	// A roles claim grants nothing: ACS decides.
	noRole := wo.user(fakeiam.User{Extra: map[string]any{"roles": []string{"mailos_admin", "tenant_admin"}}})
	if w := call(r, "GET", "/api/v1/templates", noRole); w.Code != 403 || !strings.Contains(w.Body.String(), "no MailOS role") {
		t.Fatalf("no MailOS role: %d %s", w.Code, w.Body)
	}
	if len(ten.ensured) != 0 {
		t.Fatalf("tenant provisioned before ACS allowed: %v", ten.ensured)
	}
	viewer := wo.user(fakeiam.User{}, workspacerole.Viewer)
	if w := call(r, "GET", "/api/v1/templates", viewer); w.Code != 200 {
		t.Fatalf("viewer read: %d %s", w.Code, w.Body)
	}
	if len(ten.ensured) != 1 || ten.ensured[0] != tenant {
		t.Fatalf("tenant not provisioned: %v", ten.ensured)
	}
	if w := call(r, "POST", "/api/v1/templates/t1/publish", viewer); w.Code != 403 || code(w) != "FORBIDDEN" {
		t.Fatalf("viewer publishing: %d %s", w.Code, w.Body)
	}
	svc := iam.ServiceToken("mailos-iam", tenant)
	if w := call(r, "GET", "/api/v1/templates", svc); w.Code != 403 {
		t.Fatalf("service token on a console route: %d", w.Code)
	}
	if !contains(log.actions, "access_denied") {
		t.Fatalf("refusals not audited: %v", log.actions)
	}
}

// Service and browser tokens are resolved to their application: the
// application decides the tenant, an unknown or foreign client is refused
// with its reason audited, and a spa user keeps only self-send.
func TestApplicationCallers(t *testing.T) {
	wo := newWorld(t)
	iam, r, log := wo.iam, wo.r, wo.log
	other := "0b6c1c3e-6a38-4a8f-9a59-2b9d3b6a8a11"

	w := call(r, "POST", "/api/v1/messages/send", iam.ServiceToken("core-banking", ""))
	if w.Code != 200 || !strings.Contains(w.Body.String(), tenant) {
		t.Fatalf("server application without tid: %d %s", w.Code, w.Body)
	}
	for name, c := range map[string]struct {
		token, reason string
	}{
		"unknown client": {iam.ServiceToken("intruder", tenant), "unknown_client"},
		"other tenant":   {iam.ServiceToken("core-banking", other), "tenant_mismatch"},
		"spa as service": {iam.ServiceToken("portal-web", tenant), "kind_mismatch"},
		"server user":    {wo.user(fakeiam.User{ClientID: "core-banking"}, workspacerole.Admin), "kind_mismatch"},
		"spa no scope":   {iam.UserToken(fakeiam.User{Tenant: tenant, ClientID: "portal-web"}), "scope_missing"},
	} {
		w := call(r, "POST", "/api/v1/messages/send", c.token)
		if w.Code != 403 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
			continue
		}
		if got := log.reasons[len(log.reasons)-1]; got != c.reason {
			t.Errorf("%s: audited %q, want %q", name, got, c.reason)
		}
	}
	if w := call(r, "POST", "/api/v1/messages/send", iam.ServiceToken("intruder", tenant)); strings.Contains(w.Body.String(), "not a MailOS application") {
		t.Fatal("an identity refusal names its reason to the caller")
	}

	spa := wo.user(fakeiam.User{ClientID: "portal-web", Extra: map[string]any{"scope": "openid mailos.send.self"}}, workspacerole.Admin)
	if w := call(r, "POST", "/api/v1/messages/self", spa); w.Code != 200 {
		t.Fatalf("spa self-send: %d %s", w.Code, w.Body)
	}
	if w := call(r, "GET", "/api/v1/templates", spa); w.Code != 403 {
		t.Fatalf("a spa user kept its console role: %d", w.Code)
	}
	if w := call(r, "POST", "/api/v1/messages/send", spa); w.Code != 403 {
		t.Fatalf("a spa user sent to anyone: %d", w.Code)
	}
	console := wo.user(fakeiam.User{}, workspacerole.Operator)
	if w := call(r, "POST", "/api/v1/messages/self", console); w.Code != 403 {
		t.Fatalf("a console user used self-send: %d", w.Code)
	}
}

// IAM ADR 0001 D12 steps 1 and 2 on the tenant API: a console token in
// platform context is 404 with the body of an unknown path and provisions
// no tenant (AT-10); a user token of a client that is neither the console
// nor an application, the old workspace console's (aud mailos), is 401
// (AT-52, DEC-25); a console token is never resolved as an application's.
func TestConsoleContextOnTheTenantAPI(t *testing.T) {
	wo := newWorld(t)
	iam, r, ten, log := wo.iam, wo.r, wo.ten, wo.log
	platform := iam.PlatformToken(fakeiam.PlatformUser{})
	w := call(r, "GET", "/api/v1/templates", platform)
	if w.Code != http.StatusNotFound || code(w) != "NOT_FOUND" || len(ten.ensured) != 0 {
		t.Fatalf("platform context on a tenant path: %d %s ensured %v", w.Code, w.Body, ten.ensured)
	}
	for name, raw := range map[string]string{
		"old console, aud mailos":        iam.UserToken(fakeiam.User{Tenant: tenant, ClientID: "old-console", Audience: "mailos"}),
		"old console, aud its client id": iam.UserToken(fakeiam.User{Tenant: tenant, ClientID: "old-console", Audience: "old-console"}),
		"old platform token":             iam.PlatformToken(fakeiam.PlatformUser{ClientID: fakeiam.OldPlatformClient, Extra: map[string]any{"aud": fakeiam.OldPlatformAudience}}),
	} {
		w := call(r, "GET", "/api/v1/templates", raw)
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Header().Get("WWW-Authenticate"), "invalid_token") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if !contains(log.reasons, "not_console_or_application") {
		t.Fatalf("the old console's token was not audited: %v", log.reasons)
	}
	console := wo.user(fakeiam.User{}, workspacerole.Viewer)
	if w := call(r, "GET", "/api/v1/templates", console); w.Code != 200 {
		t.Fatalf("console user: %d %s", w.Code, w.Body)
	}
}

// TestStepUp: MX4. A permitted person whose sign-in is too old or too
// weak for a sensitive operation gets RFC 9470's 401
// insufficient_user_authentication with max_age and/or acr_values (AT-24,
// AT-25); one without the permission gets 403 and no challenge (AT-30); a
// delegated token is 403 (a new sign-in cannot help).
func TestStepUp(t *testing.T) {
	wo := newWorld(t)
	r, log := wo.r, wo.log
	pub := func(u fakeiam.User) string { return wo.user(u, workspacerole.TemplatePublisher) }
	fresh := pub(fakeiam.User{})
	if w := call(r, "POST", "/api/v1/templates/t1/publish", fresh); w.Code != 200 {
		t.Fatalf("fresh MFA publish: %d %s", w.Code, w.Body)
	}
	stale := pub(fakeiam.User{AuthAge: 10 * time.Minute})
	res := call(r, "POST", "/api/v1/templates/t1/publish", stale)
	if res.Code != 401 || code(res) != "INSUFFICIENT_USER_AUTHENTICATION" {
		t.Fatalf("stale sign-in: %d %s", res.Code, res.Body)
	}
	scheme, ch, ok := stepup.Parse(res.Header().Get("WWW-Authenticate"))
	if !ok || scheme != "Bearer" || ch.MaxAge != 5*time.Minute || len(ch.ACRValues) != 0 {
		t.Fatalf("challenge %q", res.Header().Get("WWW-Authenticate"))
	}
	weak := pub(fakeiam.User{ACR: access.ACRPassword})
	res = call(r, "POST", "/api/v1/templates/t1/publish", weak)
	if _, ch, _ := stepup.Parse(res.Header().Get("WWW-Authenticate")); res.Code != 401 || len(ch.ACRValues) != 1 || ch.ACRValues[0] != access.ACRMFA {
		t.Fatalf("password-only sign-in: %d %q", res.Code, res.Header().Get("WWW-Authenticate"))
	}
	aal3 := pub(fakeiam.User{ACR: access.ACRAAL3})
	if w := call(r, "POST", "/api/v1/templates/t1/publish", aal3); w.Code != 200 {
		t.Fatalf("aal3 sign-in (AT-70): %d %s", w.Code, w.Body)
	}
	phrh := pub(fakeiam.User{ACR: "phrh"})
	if w := call(r, "POST", "/api/v1/templates/t1/publish", phrh); w.Code != 401 {
		t.Fatalf("phrh sign-in (AT-41): %d %s", w.Code, w.Body)
	}
	delegated := pub(fakeiam.User{Extra: map[string]any{"act": map[string]any{"sub": "someone"}}})
	if w := call(r, "POST", "/api/v1/templates/t1/publish", delegated); w.Code != 403 || w.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("delegated: %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}
	if !contains(log.actions, "step_up_required") {
		t.Fatal("step-up refusal not audited")
	}
	// AT-30: no permission, stale and weak: 403, no challenge.
	viewer := wo.user(fakeiam.User{ACR: access.ACRPassword, AuthAge: time.Hour}, workspacerole.Viewer)
	if w := call(r, "POST", "/api/v1/templates/t1/publish", viewer); w.Code != 403 || code(w) != "FORBIDDEN" || w.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("no permission: %d %s %q", w.Code, w.Body, w.Header().Get("WWW-Authenticate"))
	}
}

func TestBoundTokenNeedsProof(t *testing.T) {
	wo := newWorld(t)
	r := wo.r
	bound := wo.user(fakeiam.User{JKT: "some-thumbprint"}, workspacerole.Viewer)
	w := call(r, "GET", "/api/v1/templates", bound)
	if w.Code != http.StatusUnauthorized || !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "DPoP") {
		t.Fatalf("bound token without proof: %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
