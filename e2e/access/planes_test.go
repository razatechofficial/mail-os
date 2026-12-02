//go:build e2e

package access

// The two contexts from outside (IAM ADR 0001 D8, D12): the console's one
// token in platform context is 404 on every tenant route and in tenant
// context 404 on every platform route; every other token is 401 on the
// platform API, the old two-client tokens and another product's console
// token everywhere. The IAM's signed attestation activates a platform role
// in ACS: without one (no operate) every platform route is 404, with one
// the guarded routes answer while it is active and stop when it ends or
// expires; each route's sign-in is judged by its operation; the tenants
// list carries counts, never a message.

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/razatechofficial/mail-os/e2e/harness"
)

const platformRoleMessage = "Your platform role does not allow this. Activate a MailOS platform role in the IAM."

var platformRoutes = []struct{ method, path string }{
	{http.MethodGet, "/api/platform/v1/me"},
	{http.MethodGet, "/api/platform/v1/tenants"},
	{http.MethodGet, "/api/platform/v1/connectors"},
	{http.MethodGet, "/api/platform/v1/templates"},
	{http.MethodGet, "/api/platform/v1/templates/iam.auth.password_reset_requested"},
}

// A platform-context token, however privileged its holder, names no
// tenant: every /api/v1 route is 404 for it (AT-10), never "all tenants".
func TestPlatformTokenRefusedOnTenantRoutes(t *testing.T) {
	sub := uuid.NewString()
	if s := fx.Env.PlatformRole(t, sub, "platform_owner", "add", 0); s != http.StatusNoContent {
		t.Fatalf("eligibility: %d", s)
	}
	if s := fx.Env.PlatformRole(t, sub, "platform_owner", "activate", 600); s != http.StatusNoContent {
		t.Fatalf("activation: %d", s)
	}
	c := fx.Env.Platform(t, sub)
	for _, r := range routes() {
		if res := c.Do(t, r.method, r.path, body(r)); res.Status != http.StatusNotFound || res.Envelope().Error.Code != "NOT_FOUND" {
			t.Errorf("platform context on %s %s = %s, want 404", r.method, r.path, res)
		}
	}
	// The platform token does reach its own context.
	c.Expect(t, http.StatusOK, http.MethodGet, "/api/platform/v1/tenants", nil)
}

// Every platform route refuses a tenant's token: the console's token in
// tenant context, delegated or not, and a platform-context token carrying a
// tid are 404 (AT-06); a service, a platform-context token with an act,
// two audiences, the old two-client tokens (AT-52) and another product's
// console token (AT-51) are 401.
func TestTenantTokensRefusedOnPlatformRoutes(t *testing.T) {
	tenantAdmin := fx.Admin(t)
	sub := uuid.NewString()
	for _, a := range []string{"add", "activate"} {
		if s := fx.Env.PlatformRole(t, sub, "platform_owner", a, 600); s != http.StatusNoContent {
			t.Fatalf("%s: %d", a, s)
		}
	}
	platformToken := func(extra map[string]any) *harness.Client {
		return fx.Env.NewClient().WithBearer(fx.Env.PlatformToken(t, sub, extra))
	}
	notFound := map[string]*harness.Client{
		"tenant admin":            tenantAdmin,
		"delegated":               fx.As(t, harness.User{Roles: []string{admin}, Extra: map[string]any{"act": map[string]any{"sub": uuid.NewString()}}}),
		"platform token with tid": platformToken(map[string]any{"tid": fx.TenantID}),
	}
	unauthorized := map[string]*harness.Client{
		"service":                          fx.Service(t, fx.Env.IAMClient),
		"platform token with act":          platformToken(map[string]any{"act": map[string]any{"sub": uuid.NewString()}}),
		"console and tenant audiences":     platformToken(map[string]any{"aud": []string{"mailos-console", "mailos"}}),
		"old platform token":               platformToken(map[string]any{"aud": "mailos-platform", "azp": "mailos-platform-console", "client_id": "mailos-platform-console"}),
		"old platform audience":            platformToken(map[string]any{"aud": "mailos-platform"}),
		"old workspace console token":      fx.As(t, harness.User{Roles: []string{admin}, ClientID: "mailos-console", Audience: "mailos"}),
		"another product's console":        platformToken(map[string]any{"aud": "acs-console-api", "azp": "acs-console-client", "client_id": "acs-console-client"}),
		"the console for another audience": platformToken(map[string]any{"aud": "acs-console-api"}),
	}
	for _, r := range platformRoutes {
		for name, c := range notFound {
			if res := c.Do(t, r.method, r.path, nil); res.Status != http.StatusNotFound || res.Envelope().Error.Code != "NOT_FOUND" {
				t.Errorf("%s on %s %s = %s, want 404", name, r.method, r.path, res)
			}
		}
		for name, c := range unauthorized {
			if res := c.Do(t, r.method, r.path, nil); res.Status != http.StatusUnauthorized {
				t.Errorf("%s on %s %s = %s, want 401", name, r.method, r.path, res)
			}
		}
	}
	// The old two-client tokens and another product's console token are
	// refused on the tenant API too (AT-51, AT-52).
	for _, name := range []string{"old platform token", "old workspace console token", "another product's console"} {
		if res := unauthorized[name].Do(t, http.MethodGet, "/api/v1/me", nil); res.Status != http.StatusUnauthorized {
			t.Errorf("%s on /api/v1/me = %s, want 401", name, res)
		}
	}
	// And the tenant's token keeps working in its own context.
	tenantAdmin.Expect(t, http.StatusOK, http.MethodGet, "/api/v1/me", nil)
}

// The IAM's attestations drive access: no role, no operate, so every
// platform route and /me is 404 (AT-23); eligible only, still 404;
// activated, the routes answer and /me shows the role and its end; ended,
// 404 again; an activation that expires stops answering by itself; an
// activation for a person not eligible is refused.
func TestAttestationActivatesPlatformRole(t *testing.T) {
	sub := uuid.NewString()
	c := fx.Env.Platform(t, sub)
	for _, r := range platformRoutes {
		c.ExpectError(t, http.StatusNotFound, "NOT_FOUND", r.method, r.path, nil)
	}
	if s := fx.Env.PlatformRole(t, sub, "platform_operator", "activate", 600); s != http.StatusForbidden {
		t.Fatalf("activation without eligibility = %d, want 403", s)
	}
	if s := fx.Env.PlatformRole(t, sub, "platform_operator", "add", 0); s != http.StatusNoContent {
		t.Fatalf("eligibility: %d", s)
	}
	c.ExpectError(t, http.StatusNotFound, "NOT_FOUND", http.MethodGet, "/api/platform/v1/connectors", nil)
	if s := fx.Env.PlatformRole(t, sub, "platform_operator", "activate", 600); s != http.StatusNoContent {
		t.Fatalf("activation: %d", s)
	}
	for _, r := range platformRoutes {
		c.Expect(t, http.StatusOK, r.method, r.path, nil)
	}
	var me struct {
		Subject string `json:"subject"`
		Roles   []struct {
			Role      string    `json:"role"`
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"roles"`
		Eligible    []string `json:"eligible"`
		Permissions []string `json:"permissions"`
	}
	c.Expect(t, http.StatusOK, http.MethodGet, "/api/platform/v1/me", nil).Decode(t, &me)
	if me.Subject != sub || len(me.Roles) != 1 || me.Roles[0].Role != "platform_operator" ||
		me.Roles[0].ExpiresAt.Before(time.Now().Add(9*time.Minute)) || me.Roles[0].ExpiresAt.After(time.Now().Add(11*time.Minute)) ||
		len(me.Eligible) != 1 || !strings.Contains(strings.Join(me.Permissions, ","), "manage_tenants") ||
		!strings.Contains(strings.Join(me.Permissions, ","), "operate") ||
		strings.Contains(strings.Join(me.Permissions, ","), "manage_keys") {
		t.Fatalf("me: %+v", me)
	}
	tpl := c.Expect(t, http.StatusOK, http.MethodGet, "/api/platform/v1/templates/iam.auth.password_reset_requested", nil).Data()
	if harness.Str(tpl, "subject") == "" || !strings.Contains(harness.Str(tpl, "html"), "{{reset_link}}") {
		t.Fatalf("platform default: %v", tpl)
	}

	if s := fx.Env.PlatformRole(t, sub, "platform_operator", "end", 0); s != http.StatusNoContent {
		t.Fatalf("end: %d", s)
	}
	c.ExpectError(t, http.StatusNotFound, "NOT_FOUND", http.MethodGet, "/api/platform/v1/connectors", nil)

	// A short activation answers, then stops answering when it expires.
	if s := fx.Env.PlatformRole(t, sub, "platform_operator", "activate", 4); s != http.StatusNoContent {
		t.Fatalf("short activation: %d", s)
	}
	c.Expect(t, http.StatusOK, http.MethodGet, "/api/platform/v1/connectors", nil)
	harness.Eventually(t, "the activation expires", 20*time.Second, func() bool {
		return c.Do(t, http.MethodGet, "/api/platform/v1/connectors", nil).Status == http.StatusNotFound
	})
	c.ExpectError(t, http.StatusNotFound, "NOT_FOUND", http.MethodGet, "/api/platform/v1/me", nil)
}

// A replayed attestation changes nothing, a forged one is refused, and
// none needs a bearer token.
func TestRoleAttestationDelivery(t *testing.T) {
	sub := uuid.NewString()
	anon := fx.Env.NewClient()
	add := fx.Env.Attestation(t, map[string]any{"op": "mailos.role_eligibility", "action": "add", "sub": sub,
		"role": "platform_auditor", "eligibility_id": uuid.NewString()})
	anon.Expect(t, http.StatusNoContent, http.MethodPost, "/api/platform/v1/role-attestations", map[string]any{"attestation": add})
	anon.Expect(t, http.StatusNoContent, http.MethodPost, "/api/platform/v1/role-attestations", map[string]any{"attestation": add})
	forged := add[:strings.LastIndex(add, ".")+1] + "AAAA"
	anon.ExpectError(t, http.StatusUnauthorized, "", http.MethodPost, "/api/platform/v1/role-attestations", map[string]any{"attestation": forged})
	wrongAud := fx.Env.Attestation(t, map[string]any{"aud": "acs", "op": "mailos.role_eligibility", "action": "add", "sub": sub,
		"role": "platform_auditor", "eligibility_id": uuid.NewString()})
	anon.ExpectError(t, http.StatusUnauthorized, "", http.MethodPost, "/api/platform/v1/role-attestations", map[string]any{"attestation": wrongAud})
	tooLong := fx.Env.Attestation(t, map[string]any{"op": "mailos.role_activation", "action": "activate", "sub": sub, "role": "platform_auditor",
		"activation_id": uuid.NewString(), "requested_by": sub, "active_until": time.Now().Add(9 * time.Hour).Unix()})
	anon.ExpectError(t, http.StatusBadRequest, "", http.MethodPost, "/api/platform/v1/role-attestations", map[string]any{"attestation": tooLong})
}

// The tenants list counts a tenant's messages and never shows one: no
// subject, recipient or body of a message sent in the tenant appears.
func TestPlatformTenantsAreAggregatesOnly(t *testing.T) {
	op, _ := fx.NewUser(t, operator)
	box := fx.Env.NewMailbox("planes")
	subject := "Planes secret subject " + harness.Unique()
	bodyText := "planes body " + harness.Unique()
	op.Expect(t, http.StatusCreated, http.MethodPost, "/api/v1/messages/send", map[string]any{"to_email": box.Address,
		"subject": subject, "html_body": "<p>" + bodyText + "</p>", "text_body": bodyText})

	sub := uuid.NewString()
	for _, a := range []string{"add", "activate"} {
		if s := fx.Env.PlatformRole(t, sub, "platform_support", a, 600); s != http.StatusNoContent {
			t.Fatalf("%s: %d", a, s)
		}
	}
	c := fx.Env.Platform(t, sub)
	var found map[string]any
	cursor := ""
	for range 50 {
		res := c.Expect(t, http.StatusOK, http.MethodGet, "/api/platform/v1/tenants?limit=200&cursor="+cursor, nil)
		for _, needle := range []string{subject, bodyText, box.Address} {
			if strings.Contains(string(res.Body), needle) {
				t.Fatalf("the tenants list shows %q", needle)
			}
		}
		data := res.Data()
		items, _ := data["items"].([]any)
		for _, it := range items {
			m, _ := it.(map[string]any)
			if len(m) != 6 {
				t.Fatalf("tenant item fields: %v", m)
			}
			if m["id"] == fx.TenantID {
				found = m
			}
		}
		if cursor = harness.Str(data, "next_cursor"); cursor == "" {
			break
		}
	}
	if found == nil {
		t.Fatalf("tenant %s not listed", fx.TenantID)
	}
	if n, _ := found["messages_30d"].(float64); n < 1 {
		t.Fatalf("tenant aggregates: %v", found)
	}
	// Support sees tenants, not connectors or templates.
	c.ExpectError(t, http.StatusForbidden, "FORBIDDEN", http.MethodGet, "/api/platform/v1/templates", nil)
}

// The platform operation table on the running server (IAM ADR 0001 D9,
// D12 step 5): the platform API's routes are reads, so a phishing-resistant
// sign-in up to 8 hours old passes; anything weaker or older gets 401 with
// the RFC 9470 challenge (acr_values phishing-resistant, max_age 28800),
// only after the permission check passed; a token for another client is
// invalid. No platform route is of the AAL3 class yet, so AT-36 is the
// unit tests' (platform_guard_test.go).
func TestPlatformOperationAssurance(t *testing.T) {
	sub := uuid.NewString()
	for _, a := range []string{"add", "activate"} {
		if s := fx.Env.PlatformRole(t, sub, "platform_auditor", a, 600); s != http.StatusNoContent {
			t.Fatalf("%s: %d", a, s)
		}
	}
	with := func(extra map[string]any) *harness.Client {
		return fx.Env.NewClient().WithBearer(fx.Env.PlatformToken(t, sub, extra))
	}
	with(map[string]any{"auth_time": time.Now().Add(-7 * time.Hour).Unix()}).
		Expect(t, http.StatusOK, http.MethodGet, "/api/platform/v1/connectors", nil)
	with(map[string]any{"acr": "urn:iam:acr:aal3"}).Expect(t, http.StatusOK, http.MethodGet, "/api/platform/v1/connectors", nil)

	for name, extra := range map[string]map[string]any{
		"authenticator app sign-in": {"acr": "urn:iam:acr:mfa", "amr": []string{"otp", "mfa"}},
		"password sign-in":          {"acr": "urn:iam:acr:password", "amr": []string{"pwd"}},
		"no acr":                    {"acr": nil},
		"phrh":                      {"acr": "http://schemas.openid.net/pape/policies/2007/06/phishing-resistant-hardware"},
		"9-hour-old sign-in":        {"auth_time": time.Now().Add(-9 * time.Hour).Unix()},
		"no auth_time":              {"auth_time": nil},
	} {
		c := with(extra)
		for _, r := range platformRoutes {
			res := c.ExpectError(t, http.StatusUnauthorized, "INSUFFICIENT_USER_AUTHENTICATION", r.method, r.path, nil)
			ch := res.Header.Get("WWW-Authenticate")
			if !strings.Contains(ch, `error="insufficient_user_authentication"`) ||
				!strings.Contains(ch, `acr_values="urn:iam:acr:phishing-resistant"`) || !strings.Contains(ch, `max_age="28800"`) {
				t.Errorf("%s on %s %s: challenge %q", name, r.method, r.path, ch)
			}
		}
	}
	// A weak sign-in of a person without the route's permission is 403,
	// without operate 404: no challenge before the permission check.
	support := uuid.NewString()
	for _, a := range []string{"add", "activate"} {
		if s := fx.Env.PlatformRole(t, support, "platform_support", a, 600); s != http.StatusNoContent {
			t.Fatalf("support %s: %d", a, s)
		}
	}
	res := fx.Env.NewClient().WithBearer(fx.Env.PlatformToken(t, support, map[string]any{"acr": "urn:iam:acr:mfa"})).
		ExpectError(t, http.StatusForbidden, "FORBIDDEN", http.MethodGet, "/api/platform/v1/templates", nil)
	if res.Envelope().Error.Message != platformRoleMessage || strings.Contains(string(res.Body), "view_templates") {
		t.Fatalf("the 403 names a permission (DEC-21): %s", res)
	}
	fx.Env.NewClient().WithBearer(fx.Env.PlatformToken(t, uuid.NewString(), map[string]any{"acr": "urn:iam:acr:mfa"})).
		ExpectError(t, http.StatusNotFound, "NOT_FOUND", http.MethodGet, "/api/platform/v1/connectors", nil)
	for name, extra := range map[string]map[string]any{
		"another application": {"azp": "another-app", "client_id": "another-app"},
		"no azp":              {"azp": nil},
		"client_id not azp":   {"client_id": "another-app"},
	} {
		c := with(extra)
		for _, r := range platformRoutes {
			res := c.ExpectError(t, http.StatusUnauthorized, "UNAUTHORIZED", r.method, r.path, nil)
			if ch := res.Header.Get("WWW-Authenticate"); !strings.Contains(ch, `error="invalid_token"`) {
				t.Errorf("%s on %s %s: challenge %q", name, r.method, r.path, ch)
			}
		}
	}
}

// ADR 0001 rule A4 (until the lockbox ships): no platform route returns
// tenant content. A message sent in a tenant, with a unique subject, body
// and recipient, appears on no platform route, whatever role reads it.
func TestPlatformRoutesReturnNoTenantContent(t *testing.T) {
	op, _ := fx.NewUser(t, operator)
	box := fx.Env.NewMailbox("a4")
	subject := "A4 secret subject " + harness.Unique()
	bodyText := "a4 secret body " + harness.Unique()
	op.Expect(t, http.StatusCreated, http.MethodPost, "/api/v1/messages/send", map[string]any{"to_email": box.Address,
		"subject": subject, "html_body": "<p>" + bodyText + "</p>", "text_body": bodyText})

	sub := uuid.NewString()
	for _, a := range []string{"add", "activate"} {
		if s := fx.Env.PlatformRole(t, sub, "platform_owner", a, 600); s != http.StatusNoContent {
			t.Fatalf("%s: %d", a, s)
		}
	}
	c := fx.Env.Platform(t, sub)
	for _, r := range platformRoutes {
		res := c.Expect(t, http.StatusOK, r.method, r.path, nil)
		for _, needle := range []string{subject, bodyText, box.Address} {
			if strings.Contains(string(res.Body), needle) {
				t.Errorf("%s %s shows tenant content %q", r.method, r.path, needle)
			}
		}
	}
}

// The IAM's break-glass activation (ADR 0001 §3.4 rule 6): an emergency
// account activates platform_owner alone, so the attestation carries
// break_glass true, no approver and an end within an hour of iat. MailOS
// applies it for the three second-approver roles only, and refuses a
// longer window or any other role (400), changing nothing.
func TestBreakGlassAttestation(t *testing.T) {
	sub := uuid.NewString()
	for _, role := range []string{"platform_owner", "platform_operator"} {
		if s := fx.Env.PlatformRole(t, sub, role, "add", 0); s != http.StatusNoContent {
			t.Fatalf("eligibility %s: %d", role, s)
		}
	}
	anon := fx.Env.NewClient()
	deliver := func(role string, d time.Duration, extra map[string]any) *harness.Response {
		claims := map[string]any{"op": "mailos.role_activation", "action": "activate", "sub": sub, "role": role,
			"activation_id": uuid.NewString(), "requested_by": sub, "break_glass": true, "active_until": time.Now().Add(d).Unix()}
		for k, v := range extra {
			claims[k] = v
		}
		return anon.Do(t, http.MethodPost, "/api/platform/v1/role-attestations", map[string]any{"attestation": fx.Env.Attestation(t, claims)})
	}
	c := fx.Env.Platform(t, sub)
	for name, res := range map[string]*harness.Response{
		"platform_operator":    deliver("platform_operator", 30*time.Minute, nil),
		"owner for two hours":  deliver("platform_owner", 2*time.Hour, nil),
		"break_glass a string": deliver("platform_owner", 30*time.Minute, map[string]any{"break_glass": "true"}),
	} {
		if res.Status != http.StatusBadRequest {
			t.Errorf("break-glass %s = %s, want 400", name, res)
		}
	}
	c.ExpectError(t, http.StatusNotFound, "NOT_FOUND", http.MethodGet, "/api/platform/v1/connectors", nil)

	if res := deliver("platform_owner", 55*time.Minute, nil); res.Status != http.StatusNoContent {
		t.Fatalf("break-glass platform_owner = %s, want 204", res)
	}
	var me struct {
		Roles []struct {
			Role      string    `json:"role"`
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"roles"`
	}
	c.Expect(t, http.StatusOK, http.MethodGet, "/api/platform/v1/me", nil).Decode(t, &me)
	if len(me.Roles) != 1 || me.Roles[0].Role != "platform_owner" || me.Roles[0].ExpiresAt.After(time.Now().Add(time.Hour)) {
		t.Fatalf("me after break-glass: %+v", me)
	}
	c.Expect(t, http.StatusOK, http.MethodGet, "/api/platform/v1/connectors", nil)
}
