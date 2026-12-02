package middleware

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	jose "github.com/go-jose/go-jose/v4"

	"github.com/razatechofficial/mail-os/domain/access"
	"github.com/razatechofficial/mail-os/domain/platformrole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
	"github.com/razatechofficial/mail-os/infrastructure/dpop"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeacs"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeiam"
	"github.com/razatechofficial/mail-os/pkg/stepup"
)

// guardedRan counts the guarded handler's runs: a refused operation never
// runs.
type guardedRan struct{ n int }

func guarded(t *testing.T) (*fakeiam.IAM, *fakeacs.ACS, acs.Platform, *gin.Engine, *auditLog, *guardedRan) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	iam, _ := fakeiam.NewServer(t)
	f, conn := fakeacs.Dial(t)
	roles := acs.Platform{Client: acs.New(conn, time.Second)}
	log, ran := &auditLog{}, &guardedRan{}
	g := PlatformGuard{ACS: roles, Audit: log}
	r := gin.New()
	pauth := &PlatformAuth{Verifier: consoleVerifier(iam), DPoP: dpop.NewVerifier(noReplay{}, time.Minute)}
	api := r.Group("/api/platform/v1", pauth.Required())
	ok := func(c *gin.Context) { ran.n++; c.JSON(200, gin.H{"success": true}) }
	api.GET("/tenants", g.Require(platformrole.ViewTenants), ok)
	api.POST("/stop-send", g.Require(platformrole.StopSend), ok)
	api.POST("/keys", g.Require(platformrole.ManageKeys), ok)
	api.GET("/unknown", g.Require("lockbox_approve"), ok)
	return iam, f, roles, r, log, ran
}

func activate(t *testing.T, roles acs.Platform, sub string, role platformrole.Role, until time.Time) {
	t.Helper()
	ctx := context.Background()
	if err := roles.AddEligibility(ctx, sub, role); err != nil {
		t.Fatal(err)
	}
	if err := roles.Activate(ctx, sub, role, until, ""); err != nil {
		t.Fatal(err)
	}
}

// IAM ADR 0001 D12 step 4, checked in ACS on every request: without
// mailos/platform#operate (no active role, eligibility only, an expired
// activation) every platform route is 404 with the body of an unknown
// path (AT-23), audited; with operate but not the route's permission it is
// 403, generic (DEC-21); ACS down is 503.
func TestPlatformGuard(t *testing.T) {
	iam, f, roles, r, log, ran := guarded(t)
	sub := "0d6f3a7e-5b1c-4c55-9f61-2f8f1c9b6a11"
	tok := iam.PlatformToken(fakeiam.PlatformUser{Subject: sub})
	now := time.Now()
	f.Now = func() time.Time { return now }

	w := call(r, "GET", "/api/platform/v1/tenants", tok)
	if w.Code != http.StatusNotFound || code(w) != "NOT_FOUND" {
		t.Fatalf("no role: %d %s", w.Code, w.Body)
	}
	if len(log.actions) != 1 || log.actions[0] != "access_denied" || log.reasons[0] != "platform_operate" {
		t.Fatalf("refusal not audited: %v %v", log.actions, log.reasons)
	}
	if err := roles.AddEligibility(context.Background(), sub, platformrole.Support); err != nil {
		t.Fatal(err)
	}
	if w := call(r, "GET", "/api/platform/v1/tenants", tok); w.Code != http.StatusNotFound {
		t.Fatalf("eligible, not active: %d", w.Code)
	}
	if err := roles.Activate(context.Background(), sub, platformrole.Support, now.Add(time.Hour), ""); err != nil {
		t.Fatal(err)
	}
	if w := call(r, "GET", "/api/platform/v1/tenants", tok); w.Code != 200 {
		t.Fatalf("active support: %d %s", w.Code, w.Body)
	}
	w = call(r, "POST", "/api/platform/v1/keys", tok)
	if w.Code != http.StatusForbidden || code(w) != "FORBIDDEN" || !strings.Contains(w.Body.String(), PlatformRoleMessage) ||
		strings.Contains(w.Body.String(), "manage_keys") || log.reasons[len(log.reasons)-1] != "platform_permission" {
		t.Fatalf("support managing keys: %d %s %v", w.Code, w.Body, log.reasons)
	}
	now = now.Add(time.Hour + time.Second)
	if w := call(r, "GET", "/api/platform/v1/tenants", tok); w.Code != http.StatusNotFound {
		t.Fatalf("expired activation: %d", w.Code)
	}
	if ran.n != 1 {
		t.Fatalf("the handler ran %d times, want once", ran.n)
	}
	f.SetUnavailable(true)
	if w := call(r, "GET", "/api/platform/v1/tenants", tok); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("ACS down: %d %s", w.Code, w.Body)
	}
}

// IAM ADR 0001 D12 step 5, the platform operation table, after the
// permission: acr by rank, auth_time within max_age, else 401
// insufficient_user_authentication with the class's acr_values and
// max_age (RFC 9470), and the operation does not run. AT-24 (each class
// below its acr), AT-25 (stale auth_time), AT-26 (rank), AT-36 (an AAL3
// operation with a phishing-resistant token), AT-70 (aal3 meets every
// class).
func TestPlatformOperationAssurance(t *testing.T) {
	iam, _, roles, r, _, ran := guarded(t)
	operator, custodian := "1a2b3c4d-0000-4000-8000-000000000001", "1a2b3c4d-0000-4000-8000-000000000002"
	activate(t, roles, operator, platformrole.Operator, time.Now().Add(time.Hour))
	activate(t, roles, custodian, platformrole.KeyCustodian, time.Now().Add(time.Hour))
	cases := []struct {
		name, method, path, sub string
		u                       fakeiam.PlatformUser
		acr                     string
		maxAge                  string
	}{
		{"read, phishing-resistant", "GET", "/tenants", operator, fakeiam.PlatformUser{}, "", ""},
		{"read, aal3", "GET", "/tenants", operator, fakeiam.PlatformUser{ACR: access.ACRAAL3}, "", ""},
		{"read, 7 h old", "GET", "/tenants", operator, fakeiam.PlatformUser{AuthAge: 7 * time.Hour}, "", ""},
		{"read, mfa", "GET", "/tenants", operator, fakeiam.PlatformUser{ACR: access.ACRMFA}, access.ACRPhishingResistant, "28800"},
		{"read, 9 h old", "GET", "/tenants", operator, fakeiam.PlatformUser{AuthAge: 9 * time.Hour}, access.ACRPhishingResistant, "28800"},
		{"read, no auth_time", "GET", "/tenants", operator, fakeiam.PlatformUser{Extra: map[string]any{"auth_time": nil}}, access.ACRPhishingResistant, "28800"},
		{"write, fresh", "POST", "/stop-send", operator, fakeiam.PlatformUser{AuthAge: 14 * time.Minute}, "", ""},
		{"write, aal3", "POST", "/stop-send", operator, fakeiam.PlatformUser{ACR: access.ACRAAL3}, "", ""},
		{"write, 16 min old", "POST", "/stop-send", operator, fakeiam.PlatformUser{AuthAge: 16 * time.Minute}, access.ACRPhishingResistant, "900"},
		{"sensitive, aal3", "POST", "/keys", custodian, fakeiam.PlatformUser{ACR: access.ACRAAL3, AuthAge: 4 * time.Minute}, "", ""},
		{"sensitive, phishing-resistant (AT-36)", "POST", "/keys", custodian, fakeiam.PlatformUser{}, access.ACRAAL3, "300"},
		{"sensitive, aal3 6 min old", "POST", "/keys", custodian, fakeiam.PlatformUser{ACR: access.ACRAAL3, AuthAge: 6 * time.Minute}, access.ACRAAL3, "300"},
		{"sensitive, phrh", "POST", "/keys", custodian, fakeiam.PlatformUser{
			ACR: "http://schemas.openid.net/pape/policies/2007/06/phishing-resistant-hardware"}, access.ACRAAL3, "300"},
		{"read, phrh", "GET", "/tenants", operator, fakeiam.PlatformUser{
			ACR: "http://schemas.openid.net/pape/policies/2007/06/phishing-resistant-hardware"}, access.ACRPhishingResistant, "28800"},
		{"read, unknown acr", "GET", "/tenants", operator, fakeiam.PlatformUser{ACR: "urn:iam:acr:unknown"}, access.ACRPhishingResistant, "28800"},
	}
	for _, c := range cases {
		c.u.Subject = c.sub
		before := ran.n
		w := call(r, c.method, "/api/platform/v1"+c.path, iam.PlatformToken(c.u))
		ch := w.Header().Get("WWW-Authenticate")
		switch {
		case c.acr == "":
			if w.Code != 200 || ran.n != before+1 {
				t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
			}
		default:
			_, parsed, ok := stepup.Parse(ch)
			if w.Code != http.StatusUnauthorized || code(w) != "INSUFFICIENT_USER_AUTHENTICATION" || !ok ||
				!strings.Contains(ch, `error="insufficient_user_authentication"`) || len(parsed.ACRValues) != 1 || parsed.ACRValues[0] != c.acr ||
				!strings.Contains(ch, `max_age="`+c.maxAge+`"`) || !strings.Contains(w.Body.String(), `"max_age":`+c.maxAge) ||
				ran.n != before {
				t.Errorf("%s: %d %s %q (ran %d)", c.name, w.Code, w.Body, ch, ran.n-before)
			}
		}
	}
	// The challenge goes only to a caller who passed the permission check.
	weak := iam.PlatformToken(fakeiam.PlatformUser{Subject: operator, ACR: access.ACRAAL3, AuthAge: time.Hour})
	if w := call(r, "POST", "/api/platform/v1/keys", weak); w.Code != http.StatusForbidden {
		t.Fatalf("a stale token without the permission: %d %s", w.Code, w.Body)
	}
	nobody := iam.PlatformToken(fakeiam.PlatformUser{ACR: access.ACRAAL3, AuthAge: time.Hour})
	if w := call(r, "POST", "/api/platform/v1/keys", nobody); w.Code != http.StatusNotFound {
		t.Fatalf("a stale token without operate: %d %s", w.Code, w.Body)
	}
	// An operation outside the table is never served.
	if w := call(r, "GET", "/api/platform/v1/unknown", iam.PlatformToken(fakeiam.PlatformUser{Subject: operator})); w.Code != http.StatusInternalServerError {
		t.Fatalf("an operation outside the table: %d", w.Code)
	}
}

// A DPoP-bound token's challenge names the DPoP scheme, after its proof.
func TestPlatformChallengeDPoP(t *testing.T) {
	iam, _, roles, r, _, _ := guarded(t)
	sub := "1a2b3c4d-0000-4000-8000-000000000003"
	activate(t, roles, sub, platformrole.KeyCustodian, time.Now().Add(time.Hour))
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	thumb, _ := (&jose.JSONWebKey{Key: key.Public()}).Thumbprint(crypto.SHA256)
	tok := iam.PlatformToken(fakeiam.PlatformUser{Subject: sub, JKT: base64.RawURLEncoding.EncodeToString(thumb)})
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "http://example.com/api/platform/v1/keys", nil)
	req.Header.Set("Authorization", "DPoP "+tok)
	req.Header.Set("DPoP", dpopProof(t, key, "POST", "http://example.com/api/platform/v1/keys", tok))
	r.ServeHTTP(w, req)
	if ch := w.Header().Get("WWW-Authenticate"); w.Code != 401 || !strings.HasPrefix(ch, `DPoP error="insufficient_user_authentication"`) ||
		!strings.Contains(ch, `acr_values="urn:iam:acr:aal3"`) {
		t.Fatalf("a phishing-resistant DPoP-bound token on an AAL3 operation: %d %q", w.Code, ch)
	}
}

// Without ACS the platform API answers 503; a non-platform principal never
// reaches the check.
func TestPlatformGuardFailsClosed(t *testing.T) {
	gin.SetMode(gin.TestMode)
	iam, _ := fakeiam.NewServer(t)
	r := gin.New()
	r.Group("/api/platform/v1", (&PlatformAuth{Verifier: consoleVerifier(iam)}).Required()).
		GET("/tenants", PlatformGuard{}.Require(platformrole.ViewTenants), func(c *gin.Context) { c.Status(200) })
	if w := call(r, "GET", "/api/platform/v1/tenants", iam.PlatformToken(fakeiam.PlatformUser{})); w.Code != 503 {
		t.Fatalf("no ACS: %d", w.Code)
	}
	r2 := gin.New()
	r2.GET("/x", PlatformGuard{}.Require(platformrole.ViewTenants), func(c *gin.Context) { c.Status(200) })
	if w := call(r2, "GET", "/x", ""); w.Code != 401 {
		t.Fatalf("no principal: %d", w.Code)
	}
}
