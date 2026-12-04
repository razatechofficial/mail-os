package jwt_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/razatechofficial/mail-os/domain/access"
	"github.com/razatechofficial/mail-os/infrastructure/jwt"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeiam"
)

const tenant = "6f1c3c3e-6a38-4a8f-9a59-2b9d3b6a8a10"

func newVerifier(t *testing.T) (*fakeiam.IAM, *jwt.Verifier) {
	t.Helper()
	iam, _ := fakeiam.NewServer(t)
	return iam, jwt.NewVerifier(jwt.Config{Issuer: iam.Issuer, Audience: "mailos", ConsoleAudience: fakeiam.ConsoleAudience,
		ConsoleClientID: fakeiam.ConsoleClient, MinRefresh: time.Millisecond})
}

func TestUserToken(t *testing.T) {
	iam, v := newVerifier(t)
	raw := iam.UserToken(fakeiam.User{Tenant: tenant, JKT: "thumb"})
	p, err := v.Principal(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if p.Kind != access.KindUser || !p.Console || p.ClientID != fakeiam.ConsoleClient || p.TenantID != tenant || p.ACR != access.ACRMFA ||
		p.DPoPThumbprint != "thumb" || p.AuthTime.IsZero() {
		t.Fatalf("principal %+v", p)
	}
}

// The roles claim is never read (IAM ADR 0001 2b): the same principal
// with or without it, whatever it names; ACS decides.
func TestRolesClaimIgnored(t *testing.T) {
	iam, v := newVerifier(t)
	with, err := v.Principal(context.Background(), iam.UserToken(fakeiam.User{Subject: "0192f0c4-0000-7000-8000-0000000000aa",
		Tenant: tenant, Extra: map[string]any{"roles": []string{"mailos_admin", "tenant_admin"}}}))
	if err != nil {
		t.Fatal(err)
	}
	without, err := v.Principal(context.Background(), iam.UserToken(fakeiam.User{Subject: "0192f0c4-0000-7000-8000-0000000000aa", Tenant: tenant}))
	if err != nil {
		t.Fatal(err)
	}
	for _, perm := range []access.Permission{access.PermTemplatesRead, access.PermProvidersManage} {
		if with.Can(perm) || without.Can(perm) {
			t.Fatalf("a console user's token decided %s", perm)
		}
	}
	if with.Subject != without.Subject || with.Kind != without.Kind || with.TenantID != without.TenantID {
		t.Fatalf("roles changed the principal: %+v %+v", with, without)
	}
}

// A browser application's token carries its scopes and the user's
// verified address (IAM releases email and email_verified with the email
// scope).
func TestUserTokenScopesAndEmail(t *testing.T) {
	iam, v := newVerifier(t)
	raw := iam.UserToken(fakeiam.User{Tenant: tenant, ClientID: "portal-web", Extra: map[string]any{
		"scope": "openid email mailos.send.self", "email": "ana@example.com", "email_verified": true}})
	p, err := v.Principal(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if !p.HasScope("mailos.send.self") || len(p.Scopes) != 3 || p.Email != "ana@example.com" || !p.EmailVerified || p.ClientID != "portal-web" || p.Console {
		t.Fatalf("principal %+v", p)
	}
	unverified := iam.UserToken(fakeiam.User{Tenant: tenant, Extra: map[string]any{"email": "ana@example.com", "email_verified": "true"}})
	if p, err := v.Principal(context.Background(), unverified); err != nil || p.EmailVerified {
		t.Fatalf("a string email_verified counted as verified: %+v %v", p, err)
	}
}

// AT-49 (MailOS side): a console token's aud is exactly the console
// audience and its azp the console's one client; the IAM is no audience.
func TestConsoleTokenShape(t *testing.T) {
	iam, v := newVerifier(t)
	for name, aud := range map[string]any{"string": fakeiam.ConsoleAudience, "array": []string{fakeiam.ConsoleAudience}} {
		if p, err := v.Principal(context.Background(), iam.UserToken(fakeiam.User{Tenant: tenant, Audience: aud})); err != nil || !p.Console {
			t.Fatalf("%s aud: %+v %v", name, p, err)
		}
	}
	for name, aud := range map[string]any{
		"and the IAM":          []string{fakeiam.ConsoleAudience, iam.Issuer},
		"and the client":       []string{fakeiam.ConsoleAudience, fakeiam.ConsoleClient},
		"and the services aud": []string{fakeiam.ConsoleAudience, "mailos"},
	} {
		raw := iam.UserToken(fakeiam.User{Tenant: tenant, Audience: aud})
		if _, err := v.Principal(context.Background(), raw); !errors.Is(err, jwt.ErrInvalid) {
			t.Errorf("console audience %s: err = %v", name, err)
		}
	}
	unconfigured := jwt.NewVerifier(jwt.Config{Issuer: iam.Issuer, Audience: "mailos", ConsoleAudience: fakeiam.ConsoleAudience})
	if _, err := unconfigured.Principal(context.Background(), iam.UserToken(fakeiam.User{Tenant: tenant})); !errors.Is(err, jwt.ErrInvalid) {
		t.Fatalf("a console token accepted with no console client configured: %v", err)
	}
}

func TestServiceToken(t *testing.T) {
	iam, v := newVerifier(t)
	p, err := v.Principal(context.Background(), iam.ServiceToken("mailos-iam", tenant))
	if err != nil {
		t.Fatal(err)
	}
	if p.Kind != access.KindService || p.ClientID != "mailos-iam" || p.TenantID != tenant {
		t.Fatalf("principal %+v", p)
	}
}

// Every forged, misdirected or expired token is refused.
func TestRefusals(t *testing.T) {
	iam, v := newVerifier(t)
	now := time.Now()
	base := func() map[string]any {
		return map[string]any{"iss": iam.Issuer, "sub": "u1", "aud": "mailos", "tid": tenant,
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix()}
	}
	mutate := func(f func(map[string]any)) map[string]any { c := base(); f(c); return c }
	cases := map[string]string{
		"unpublished key":   iam.Sign(iam.Unpublished, "at+jwt", base()),
		"wrong typ":         iam.Sign(iam.Keys[0], "JWT", base()),
		"message signature": iam.Sign(iam.Keys[0], "mailos-msg+jwt", base()),
		"other issuer":      iam.Sign(iam.Keys[0], "at+jwt", mutate(func(c map[string]any) { c["iss"] = "https://evil.example" })),
		"expired":           iam.Sign(iam.Keys[0], "at+jwt", mutate(func(c map[string]any) { c["exp"] = now.Add(-2 * time.Minute).Unix() })),
		"no exp":            iam.Sign(iam.Keys[0], "at+jwt", mutate(func(c map[string]any) { delete(c, "exp") })),
		"future iat":        iam.Sign(iam.Keys[0], "at+jwt", mutate(func(c map[string]any) { c["iat"] = now.Add(time.Hour).Unix() })),
		"other audience":    iam.Sign(iam.Keys[0], "at+jwt", mutate(func(c map[string]any) { c["aud"] = "xdr" })),
		"user without tid":  iam.Sign(iam.Keys[0], "at+jwt", mutate(func(c map[string]any) { delete(c, "tid") })),
		"tid not a UUID":    iam.Sign(iam.Keys[0], "at+jwt", mutate(func(c map[string]any) { c["tid"] = "not-a-uuid" })),
		"org not a UUID":    iam.Sign(iam.Keys[0], "at+jwt", mutate(func(c map[string]any) { c["org_id"] = "../other" })),
		"security event":    iam.Sign(iam.Keys[0], "at+jwt", mutate(func(c map[string]any) { c["events"] = map[string]any{} })),
		"service for console audience": iam.Sign(iam.Keys[0], "at+jwt", mutate(func(c map[string]any) {
			c["sub"], c["client_id"], c["aud"] = "client:x", "x", "mailos-console"
		})),
		"service client_id mismatch": iam.Sign(iam.Keys[0], "at+jwt", mutate(func(c map[string]any) {
			c["sub"], c["client_id"] = "client:x", "y"
		})),
		"not a jws": "not.a.token",
	}
	for name, raw := range cases {
		if _, err := v.Principal(context.Background(), raw); !errors.Is(err, jwt.ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

// A token whose alg is not its key's algorithm is refused, even when the
// key could verify it: RS256 presented for the PS256 key.
func TestAlgorithmBoundToKey(t *testing.T) {
	iam, v := newVerifier(t)
	k := iam.Keys[0]
	k.Algorithm = jose.RS256
	raw := iam.Sign(k, "at+jwt", map[string]any{"iss": iam.Issuer, "sub": "u", "aud": "mailos", "tid": tenant,
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()})
	if _, err := v.Principal(context.Background(), raw); !errors.Is(err, jwt.ErrInvalid) || !strings.Contains(err.Error(), "alg") {
		t.Fatalf("alg swap: %v", err)
	}
}

// Verify names the kind of a signature refusal beside ErrInvalid.
func TestVerifyRefusalKinds(t *testing.T) {
	iam, v := newVerifier(t)
	claims := map[string]any{"iss": iam.Issuer, "sub": "u", "aud": "mailos",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
	swapped := iam.Keys[0]
	swapped.Algorithm = jose.RS256
	good := iam.Sign(iam.Keys[0], "at+jwt", claims)
	other := iam.Sign(iam.Keys[0], "at+jwt", map[string]any{"sub": "other"})
	forged := good[:strings.LastIndex(good, ".")] + other[strings.LastIndex(other, "."):]
	for name, tc := range map[string]struct {
		raw  string
		kind error
	}{
		"typ":         {iam.Sign(iam.Keys[0], "JWT", claims), jwt.ErrType},
		"unknown kid": {iam.Sign(iam.Unpublished, "at+jwt", claims), jwt.ErrUnknownKey},
		"alg swap":    {iam.Sign(swapped, "at+jwt", claims), jwt.ErrAlgorithm},
		"signature":   {forged, jwt.ErrSignature},
	} {
		_, err := v.Verify(context.Background(), tc.raw, "at+jwt")
		if !errors.Is(err, jwt.ErrInvalid) || !errors.Is(err, tc.kind) {
			t.Errorf("%s: err = %v, want ErrInvalid and %v", name, err, tc.kind)
		}
	}
}

// A key IAM adds after MailOS cached the JWKS is picked up by kid.
func TestRotationRefetches(t *testing.T) {
	iam, v := newVerifier(t)
	if _, err := v.Principal(context.Background(), iam.ServiceToken("a", tenant)); err != nil {
		t.Fatal(err)
	}
	iam.Keys = append([]fakeiam.Key{iam.Unpublished}, iam.Keys...)
	if _, err := v.Principal(context.Background(), iam.UserToken(fakeiam.User{Tenant: tenant})); err != nil {
		t.Fatalf("rotated key: %v", err)
	}
}

func TestIAMDownIsUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer srv.Close()
	iam := fakeiam.New(srv.URL)
	v := jwt.NewVerifier(jwt.Config{Issuer: srv.URL, Audience: "mailos"})
	_, err := v.Principal(context.Background(), iam.ServiceToken("a", tenant))
	if !errors.Is(err, jwt.ErrUnavailable) || errors.Is(err, jwt.ErrInvalid) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

func TestDiscoveryMustNameIssuer(t *testing.T) {
	iam, srv := fakeiam.NewServer(t)
	v := jwt.NewVerifier(jwt.Config{Issuer: strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), Audience: "mailos"})
	_, err := v.Principal(context.Background(), iam.ServiceToken("a", tenant))
	if !errors.Is(err, jwt.ErrUnavailable) {
		t.Fatalf("discovery for another issuer accepted: %v", err)
	}
}

// TestContextMatrix is IAM ADR 0001 D8 and D12 steps 1 and 2, every token
// shape against both APIs. A console token (aud exactly the console
// audience, azp the console's one client) is accepted on the API of its
// context and is ErrWrongContext (404) on the other: a tid on the platform
// API (AT-06), none on the tenant API (AT-10, never "all tenants").
// Another product's console token (AT-51) and the old two-client tokens
// (AT-52) are ErrInvalid (401) on both.
func TestContextMatrix(t *testing.T) {
	iam, v := newVerifier(t)
	now := time.Now()
	person := "0d6f3a7e-5b1c-4c55-9f61-2f8f1c9b6a11"
	claims := func(kv ...any) map[string]any {
		c := map[string]any{"iss": iam.Issuer, "sub": person, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
			"aud": fakeiam.ConsoleAudience, "client_id": fakeiam.ConsoleClient, "azp": fakeiam.ConsoleClient,
			"acr": access.ACRPhishingResistant, "auth_time": now.Unix()}
		for i := 0; i < len(kv); i += 2 {
			if kv[i+1] == nil {
				delete(c, kv[i].(string))
				continue
			}
			c[kv[i].(string)] = kv[i+1]
		}
		return c
	}
	sign := func(c map[string]any) string { return iam.Sign(iam.Keys[0], "at+jwt", c) }
	const (
		refused = iota // 401 on both
		tenantAPI
		platformAPI
		application // a browser application's user: accepted by the verifier, the registry decides
	)
	cases := []struct {
		name   string
		token  string
		accept int
	}{
		{"platform context", sign(claims()), platformAPI},
		{"platform context, aud array", sign(claims("aud", []string{fakeiam.ConsoleAudience})), platformAPI},
		{"platform context, DPoP-bound", sign(claims("cnf", map[string]any{"jkt": "thumb"})), platformAPI},
		{"platform context, azp only", sign(claims("client_id", nil)), platformAPI},
		{"platform context, client_id in another case", sign(claims("client_id", "MAILOS-CONSOLE-CLIENT")), refused},
		{"console token without azp", sign(claims("azp", nil)), refused},
		{"console token, client_id not its azp", sign(claims("client_id", "other-app")), refused},
		{"console token of another client", sign(claims("azp", "acs-console-client", "client_id", "acs-console-client")), refused},
		{"another product's console token (AT-51)", sign(claims("aud", "acs-console-api", "azp", "acs-console-client", "client_id", "acs-console-client")), refused},
		{"tenant context", sign(claims("tid", tenant)), tenantAPI},
		{"tenant context with org", sign(claims("tid", tenant, "org_id", tenant)), tenantAPI},
		{"tenant_id without tid", sign(claims("tenant_id", tenant)), refused},
		{"empty tid", sign(claims("tid", "")), refused},
		{"tid not a UUID", sign(claims("tid", "all")), refused},
		{"org_id without tid", sign(claims("org_id", tenant)), refused},
		{"organization_uuid without tid", sign(claims("organization_uuid", tenant)), refused},
		{"platform context with act", sign(claims("act", map[string]any{"sub": "op"})), -1},
		{"console and services audiences", sign(claims("aud", []string{fakeiam.ConsoleAudience, "mailos"})), refused},
		{"console and send audiences", sign(claims("aud", []string{fakeiam.ConsoleAudience, "mailos-send"})), refused},
		{"console and another resource", sign(claims("aud", []string{fakeiam.ConsoleAudience, "xdr"})), refused},
		{"console audience, service subject", sign(claims("sub", "client:x", "client_id", "x", "azp", "x")), refused},
		{"console audience, service subject of the console", sign(claims("sub", "client:"+fakeiam.ConsoleClient)), refused},
		{"sub not a UUID", sign(claims("sub", "alice")), refused},
		{"expired", sign(claims("exp", now.Add(-time.Hour).Unix())), refused},
		{"other issuer", sign(claims("iss", "https://evil.example")), refused},
		{"unpublished key", iam.Sign(iam.Unpublished, "at+jwt", claims()), refused},
		{"wrong typ", iam.Sign(iam.Keys[0], "JWT", claims()), refused},
		{"security event", sign(claims("events", map[string]any{})), refused},
		{"no audience", sign(claims("aud", nil)), refused},

		// The two-client tokens (AT-52, DEC-25).
		{"old platform token", iam.Sign(iam.Keys[0], "at+jwt", claims("aud", fakeiam.OldPlatformAudience,
			"azp", fakeiam.OldPlatformClient, "client_id", fakeiam.OldPlatformClient)), refused},
		{"old platform audience, console client", sign(claims("aud", fakeiam.OldPlatformAudience)), refused},
		{"old workspace console, its client as aud", iam.UserToken(fakeiam.User{Tenant: tenant, ClientID: "old-console", Audience: "old-console"}), refused},
		{"services audience issued to the console", iam.UserToken(fakeiam.User{Tenant: tenant, Audience: "mailos"}), refused},
		{"tenant-plane audience", iam.UserToken(fakeiam.User{Tenant: tenant, Audience: "mailos-tenant"}), refused},
		{"send audience", iam.UserToken(fakeiam.User{Tenant: tenant, Audience: "mailos-send"}), refused},

		{"console user (default)", iam.UserToken(fakeiam.User{Tenant: tenant}), tenantAPI},
		{"delegated console user", iam.UserToken(fakeiam.User{Tenant: tenant, Extra: map[string]any{"act": map[string]any{"sub": "op"}}}), tenantAPI},
		{"service", iam.ServiceToken("mailos-iam", tenant), tenantAPI},
		{"service without tenant", iam.ServiceToken("mailos-iam", ""), tenantAPI},
		{"application user", iam.UserToken(fakeiam.User{Tenant: tenant, ClientID: "portal-web"}), application},
		{"application user without tid", iam.UserToken(fakeiam.User{ClientID: "portal-web"}), refused},
		{"services audience, no client", sign(claims("aud", "mailos", "azp", nil, "client_id", nil, "tid", tenant)), refused},
		{"services and send audiences", iam.UserToken(fakeiam.User{Tenant: tenant, ClientID: "portal-web", Audience: []string{"mailos", "mailos-send"}}), refused},
	}
	for _, c := range cases {
		_, terr := v.Principal(context.Background(), c.token)
		pp, perr := v.PlatformPrincipal(context.Background(), c.token)
		wantT, wantP := jwt.ErrInvalid, jwt.ErrInvalid
		switch c.accept {
		case tenantAPI, application:
			wantT, wantP = nil, jwt.ErrInvalid
			if c.accept == tenantAPI && !strings.HasPrefix(c.name, "service") {
				wantP = jwt.ErrWrongContext
			}
		case platformAPI:
			wantT, wantP = jwt.ErrWrongContext, nil
		case -1: // a delegated platform-context token: the wrong context first on the tenant API
			wantT, wantP = jwt.ErrWrongContext, jwt.ErrInvalid
		}
		for api, got := range map[string][2]error{"tenant": {terr, wantT}, "platform": {perr, wantP}} {
			err, want := got[0], got[1]
			if (want == nil) != (err == nil) || (want != nil && !errors.Is(err, want)) {
				t.Errorf("%s on the %s API: err = %v, want %v", c.name, api, err, want)
			}
			if errors.Is(err, jwt.ErrWrongContext) && errors.Is(err, jwt.ErrInvalid) {
				t.Errorf("%s on the %s API: the wrong context is not an invalid token", c.name, api)
			}
		}
		if perr == nil {
			if pp.Kind != access.KindPlatform || !pp.Console || pp.Subject != person || pp.TenantID != "" || pp.OrgID != "" ||
				pp.Delegated || pp.ClientID != fakeiam.ConsoleClient || pp.ACR != access.ACRPhishingResistant {
				t.Errorf("%s: principal %+v", c.name, pp)
			}
		}
	}
}

// A platform principal carries the token's binding and sign-in facts.
func TestPlatformPrincipalFields(t *testing.T) {
	iam, v := newVerifier(t)
	now := time.Now()
	raw := iam.Sign(iam.Keys[1], "at+jwt", map[string]any{"iss": iam.Issuer, "sub": "0D6F3A7E-5B1C-4C55-9F61-2F8F1C9B6A11",
		"aud": fakeiam.ConsoleAudience, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "azp": fakeiam.ConsoleClient,
		"auth_time": now.Add(-time.Minute).Unix(), "sid": "s1", "jti": "j1", "email": "ops@example.com",
		"amr": []string{"hwk"}, "scope": "openid email", "cnf": map[string]any{"jkt": "thumb"}, "roles": []string{"mailos_admin"}})
	p, err := v.PlatformPrincipal(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if p.Subject != "0d6f3a7e-5b1c-4c55-9f61-2f8f1c9b6a11" || p.ClientID != fakeiam.ConsoleClient || p.SessionID != "s1" || p.TokenID != "j1" ||
		p.Email != "ops@example.com" || p.DPoPThumbprint != "thumb" || p.AuthTime.IsZero() || !p.HasScope("email") {
		t.Fatalf("principal %+v", p)
	}
}

// With JWKSURL the verifier reads that key set only: the IAM's approval
// keys verify an attestation, and a token signed with the IAM's token key
// (published in the discovery document's JWKS) does not.
func TestFixedJWKSURL(t *testing.T) {
	tokenKeys := fakeiam.New("http://unused")
	approval := fakeiam.New("http://unused")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/acs-approval-jwks.json":
			_ = json.NewEncoder(w).Encode(approval.JWKS())
		case "/.well-known/jwks.json":
			_ = json.NewEncoder(w).Encode(tokenKeys.JWKS())
		case "/.well-known/openid-configuration":
			t.Error("a fixed JWKS URL must not read the discovery document")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	v := jwt.NewVerifier(jwt.Config{Issuer: srv.URL, JWKSURL: srv.URL + "/.well-known/acs-approval-jwks.json", MinRefresh: time.Millisecond})
	claims := map[string]any{"iss": srv.URL, "aud": "mailos", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
	if _, err := v.Verify(context.Background(), approval.Sign(approval.Keys[1], "acs-approval+jwt", claims), "acs-approval+jwt"); err != nil {
		t.Fatalf("attestation: %v", err)
	}
	if _, err := v.Verify(context.Background(), tokenKeys.Sign(tokenKeys.Keys[1], "acs-approval+jwt", claims), "acs-approval+jwt"); !errors.Is(err, jwt.ErrUnknownKey) {
		t.Fatalf("token key accepted for an attestation: %v", err)
	}
}
