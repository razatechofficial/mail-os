package acs_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/test/bufconn"

	"github.com/razatechofficial/mail-os/infrastructure/acs"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeacs"
)

var platform = acs.Object{Type: "mailos/platform", ID: "global"}

const alice = "0d6f3a7e-5b1c-4c55-9f61-2f8f1c9b6a11"

func newClient(t *testing.T) (*fakeacs.ACS, *acs.Client) {
	t.Helper()
	f, conn := fakeacs.Dial(t)
	return f, acs.New(conn, time.Second)
}

// A write with an expiry grants until the expiry and no longer; a delete
// takes it away; every call is in the platform scope.
func TestWriteCheckExpiryAndDelete(t *testing.T) {
	f, c := newClient(t)
	ctx := context.Background()
	now := time.Now()
	f.Now = func() time.Time { return now }
	if _, err := c.Write(ctx, acs.PlatformTenant, []acs.Update{
		acs.Touch(platform, "eligible_platform_auditor", acs.User(alice), time.Time{}),
		acs.Touch(platform, "platform_auditor", acs.User(alice), now.Add(time.Hour)),
	}, "k1"); err != nil {
		t.Fatal(err)
	}
	ok, err := c.Check(ctx, acs.PlatformTenant, platform, "view_audit", acs.User(alice))
	if err != nil || !ok {
		t.Fatalf("active auditor: %v %v", ok, err)
	}
	if ok, _ := c.Check(ctx, acs.PlatformTenant, platform, "manage_keys", acs.User(alice)); ok {
		t.Fatal("auditor can manage keys")
	}
	got, err := c.CheckEach(ctx, acs.PlatformTenant, platform, []string{"view_overview", "manage_keys", "view_tenants"}, acs.User(alice))
	if err != nil || !slices.Equal(got, []bool{true, false, true}) {
		t.Fatalf("bulk: %v %v", got, err)
	}
	rels, err := c.Read(ctx, acs.PlatformTenant, acs.Filter{ResourceType: platform.Type, ResourceID: platform.ID, Subject: acs.User(alice)})
	if err != nil || len(rels) != 2 {
		t.Fatalf("read: %+v %v", rels, err)
	}
	for _, r := range rels {
		if r.Relation == "platform_auditor" && !r.ExpiresAt.Equal(now.Add(time.Hour).Truncate(time.Nanosecond)) {
			t.Fatalf("expiry read back as %s", r.ExpiresAt)
		}
		if r.Relation == "eligible_platform_auditor" && !r.ExpiresAt.IsZero() {
			t.Fatalf("eligibility expires: %+v", r)
		}
	}

	now = now.Add(time.Hour + time.Second)
	if ok, _ := c.Check(ctx, acs.PlatformTenant, platform, "view_audit", acs.User(alice)); ok {
		t.Fatal("an expired activation still grants")
	}
	now = now.Add(-2 * time.Second)
	if _, err := c.Write(ctx, acs.PlatformTenant, []acs.Update{acs.Delete(platform, "platform_auditor", acs.User(alice))}, ""); err != nil {
		t.Fatal(err)
	}
	if ok, _ := c.Check(ctx, acs.PlatformTenant, platform, "view_audit", acs.User(alice)); ok {
		t.Fatal("a deleted activation still grants")
	}
	for _, call := range f.Calls() {
		if call[len(call)-len(" platform"):] != " platform" {
			t.Errorf("call %q is not in the platform scope", call)
		}
	}
}

// ACS's refusals come back as RefusedError with ACS's reason; an ACS that
// does not answer is ErrUnavailable.
func TestErrors(t *testing.T) {
	f, c := newClient(t)
	ctx := context.Background()
	_, err := c.Check(ctx, "6f1c3c3e-6a38-4a8f-9a59-2b9d3b6a8a10", platform, "view_overview", acs.User(alice))
	if acs.Reason(err) != "TENANT_MISMATCH" || errors.Is(err, acs.ErrUnavailable) {
		t.Fatalf("tenant scope: %v", err)
	}
	_, err = c.Write(ctx, acs.PlatformTenant, []acs.Update{acs.Touch(platform, "platform_owner", acs.User(alice), time.Time{})}, "")
	if acs.Reason(err) != "EXPIRY_REQUIRED" {
		t.Fatalf("activation without expiry: %v", err)
	}
	_, err = c.Write(ctx, acs.PlatformTenant, []acs.Update{acs.Touch(platform, "platform_owner", acs.User(alice), time.Now().Add(9*time.Hour))}, "")
	if acs.Reason(err) != "EXPIRY_OUT_OF_RANGE" {
		t.Fatalf("activation past the horizon: %v", err)
	}
	_, err = c.Write(ctx, acs.PlatformTenant, []acs.Update{acs.Touch(platform, "eligible_platform_owner", acs.Subject{Type: "service_account", ID: "s"}, time.Time{})}, "")
	if acs.Reason(err) != "SUBJECT_NOT_PLATFORM" {
		t.Fatalf("service account subject: %v", err)
	}
	f.SetUnavailable(true)
	if _, err := c.Check(ctx, acs.PlatformTenant, platform, "view_overview", acs.User(alice)); !errors.Is(err, acs.ErrUnavailable) || acs.Reason(err) != "" {
		t.Fatalf("down: %v", err)
	}
	if _, err := c.CheckEach(ctx, acs.PlatformTenant, platform, []string{"view_overview"}, acs.User(alice)); !errors.Is(err, acs.ErrUnavailable) {
		t.Fatalf("down, bulk: %v", err)
	}
	if _, err := c.Write(ctx, acs.PlatformTenant, []acs.Update{acs.Delete(platform, "platform_owner", acs.User(alice))}, ""); !errors.Is(err, acs.ErrUnavailable) {
		t.Fatalf("down, write: %v", err)
	}
}

// A call that outlasts the timeout is ErrUnavailable, not a hang.
func TestUnreachable(t *testing.T) {
	c, err := acs.Dial(acs.Config{Endpoint: "127.0.0.1:1", TokenURL: "http://127.0.0.1:1/token", ClientID: "mailos", Insecure: true, Timeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Check(context.Background(), acs.PlatformTenant, platform, "view_overview", acs.User(alice)); !errors.Is(err, acs.ErrUnavailable) {
		t.Fatalf("unreachable: %v", err)
	}
}

func TestDialNeedsCredentials(t *testing.T) {
	for _, cfg := range []acs.Config{
		{TokenURL: "https://iam/token", ClientID: "mailos"},
		{Endpoint: "acs:9090", ClientID: "mailos"},
		{Endpoint: "acs:9090", TokenURL: "https://iam/token"},
		{Endpoint: "acs:9090", TokenURL: "https://iam/token", ClientID: "mailos"}, // TLS without a certificate
	} {
		if _, err := acs.Dial(cfg); err == nil {
			t.Errorf("%+v dialled", cfg)
		}
	}
}

// The token source asks for client credentials for api://acs, caches the
// token until shortly before it expires, and sends it as a bearer.
func TestTokenSource(t *testing.T) {
	var fetched atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("client_id") != "mailos" || r.PostForm.Get("resource") != acs.Resource {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request"})
			return
		}
		n := fetched.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "t" + string(rune('0'+n)), "expires_in": 120})
	}))
	defer srv.Close()
	now := time.Now()
	ts := &acs.TokenSource{URL: srv.URL, ClientID: "mailos", Insecure: true, Now: func() time.Time { return now }}
	md, err := ts.GetRequestMetadata(context.Background())
	if err != nil || md["authorization"] != "Bearer t1" {
		t.Fatalf("%v %v", md, err)
	}
	if tok, _ := ts.Token(context.Background()); tok != "t1" || fetched.Load() != 1 {
		t.Fatal("token not cached")
	}
	now = now.Add(100 * time.Second)
	if tok, _ := ts.Token(context.Background()); tok != "t2" {
		t.Fatalf("token not refreshed before expiry: %s", tok)
	}
	if ts.RequireTransportSecurity() {
		t.Fatal("insecure source requires TLS")
	}
	bad := &acs.TokenSource{URL: srv.URL, ClientID: "other"}
	if _, err := bad.Token(context.Background()); !errors.Is(err, acs.ErrUnavailable) || !bad.RequireTransportSecurity() {
		t.Fatalf("refused token: %v", err)
	}
}

// The fake verifies tokens when asked: a call carries the bearer token.
func TestBearerSent(t *testing.T) {
	f, conn := fakeacs.Dial(t)
	var seen atomic.Value
	f.Authenticate = func(_ context.Context, tok string) error {
		seen.Store(tok)
		return nil
	}
	c := acs.New(conn, time.Second)
	if _, err := c.Check(context.Background(), acs.PlatformTenant, platform, "view_overview", acs.User(alice)); err != nil {
		t.Fatal(err)
	}
	if seen.Load() != "" {
		t.Fatalf("no per-RPC credential configured, yet a token arrived: %v", seen.Load())
	}
	f.Authenticate = func(context.Context, string) error { return errors.New("bad token") }
	if _, err := c.Check(context.Background(), acs.PlatformTenant, platform, "view_overview", acs.User(alice)); !errors.Is(err, acs.ErrUnavailable) {
		t.Fatalf("MailOS's credential refused: %v", err)
	}
}

// The IAM's token endpoint down (or refusing MailOS) before any call
// reaches ACS is ErrUnavailable, never a refusal: callers answer 503 and
// fail closed (MailOS readiness §4.7). Nothing reaches ACS.
func TestTokenEndpointDownIsUnavailable(t *testing.T) {
	f, _ := fakeacs.Dial(t)
	lis := bufconn.Listen(1 << 20)
	s := grpc.NewServer()
	f.Register(s)
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	dialer := grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) })

	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failing.Close()
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	for name, url := range map[string]string{"503": failing.URL, "unreachable": closed.URL} {
		c, err := acs.Dial(acs.Config{Endpoint: "127.0.0.1:9", TokenURL: url, ClientID: "mailos", Insecure: true, Timeout: time.Second}, dialer)
		if err != nil {
			t.Fatal(err)
		}
		const tid = "6f1c3c3e-6a38-4a8f-9a59-2b9d3b6a8a10"
		_, err = c.Check(context.Background(), tid, acs.Object{Type: "mailos/workspace", ID: tid}, "access", acs.User(alice))
		if !errors.Is(err, acs.ErrUnavailable) || acs.Reason(err) != "" || errors.Is(err, acs.ErrNotBound) {
			t.Errorf("%s: check: %v", name, err)
		}
		_, err = c.CheckEach(context.Background(), acs.PlatformTenant, platform, []string{"view_overview"}, acs.User(alice))
		if !errors.Is(err, acs.ErrUnavailable) {
			t.Errorf("%s: bulk: %v", name, err)
		}
		_, err = c.Write(context.Background(), tid, []acs.Update{acs.Delete(acs.Object{Type: "mailos/workspace", ID: tid}, "admin", acs.User(alice))}, "")
		if !errors.Is(err, acs.ErrUnavailable) {
			t.Errorf("%s: write: %v", name, err)
		}
		_ = c.Close()
	}
	if calls := f.Calls(); len(calls) != 0 {
		t.Fatalf("calls reached ACS without a token: %v", calls)
	}
}

// A tenant scope's refusals are typed: not bound and a subject outside
// the tenant, each matched by errors.Is and neither an outage.
func TestTenantRefusalsAreTyped(t *testing.T) {
	f, c := newClient(t)
	ctx := context.Background()
	const tid = "6f1c3c3e-6a38-4a8f-9a59-2b9d3b6a8a10"
	ws := acs.Object{Type: "mailos/workspace", ID: tid}
	_, err := c.Check(ctx, tid, ws, "access", acs.User(alice))
	if !errors.Is(err, acs.ErrNotBound) || errors.Is(err, acs.ErrSubjectNotInTenant) || errors.Is(err, acs.ErrUnavailable) {
		t.Fatalf("not bound: %v", err)
	}
	// Installed, its tenant.bind pending: ACS's GRANT_DENIED with the
	// refusal class no_policy_in_tenant is not bound too, alone and per
	// item of a bulk check.
	f.Install(tid)
	_, err = c.Check(ctx, tid, ws, "access", acs.User(alice))
	var refused *acs.RefusedError
	if !errors.Is(err, acs.ErrNotBound) || acs.Reason(err) != acs.ReasonGrantDenied || errors.Is(err, acs.ErrUnavailable) ||
		!errors.As(err, &refused) || refused.Refusal != acs.RefusalNoPolicyInTenant {
		t.Fatalf("bind pending: %v", err)
	}
	item := &acs.RefusedError{Reason: acs.ReasonGrantDenied, Refusal: acs.RefusalNoPolicyInTenant, Message: "enabled: denied"}
	if !errors.Is(item, acs.ErrNotBound) {
		t.Fatalf("bind pending, bulk item: %v", item)
	}
	if other := (&acs.RefusedError{Reason: acs.ReasonGrantDenied, Message: "permission mailos/workspace#x is not in the app's policy"}); errors.Is(other, acs.ErrNotBound) {
		t.Fatalf("another GRANT_DENIED matched not bound: %v", other)
	}
	// The refusal class decides when ACS names one, whatever the message.
	if other := (&acs.RefusedError{Reason: acs.ReasonGrantDenied, Refusal: "core_prefixed", Message: acs.NoPolicyMessage}); errors.Is(other, acs.ErrNotBound) {
		t.Fatalf("another refusal class matched not bound: %v", other)
	}
	// An older ACS sends the message alone: the fallback still reads it
	// as not bound.
	f.NoRefusalClass = true
	_, err = c.Check(ctx, tid, ws, "access", acs.User(alice))
	if !errors.Is(err, acs.ErrNotBound) || !errors.As(err, &refused) || refused.Refusal != "" {
		t.Fatalf("bind pending, older ACS: %v", err)
	}
	if item := (&acs.RefusedError{Reason: acs.ReasonGrantDenied, Message: "enabled: " + acs.NoPolicyMessage}); !errors.Is(item, acs.ErrNotBound) {
		t.Fatalf("bind pending, older ACS, bulk item: %v", item)
	}
	f.NoRefusalClass = false
	f.Bind(tid)
	_, err = c.Check(ctx, tid, ws, "access", acs.User(alice))
	if !errors.Is(err, acs.ErrSubjectNotInTenant) || errors.Is(err, acs.ErrNotBound) {
		t.Fatalf("not a member: %v", err)
	}
	_, err = c.CheckEach(ctx, tid, ws, []string{"enabled", "access"}, acs.User(alice))
	if !errors.Is(err, acs.ErrSubjectNotInTenant) {
		t.Fatalf("not a member, bulk: %v", err)
	}
	_, err = c.Write(ctx, tid, []acs.Update{acs.Touch(ws, "operator", acs.TeamMembers("t1"), time.Time{})}, "")
	if !errors.Is(err, acs.ErrSubjectNotInTenant) {
		t.Fatalf("another tenant's team: %v", err)
	}
	f.AddMember(tid, alice, fakeacs.Member)
	if ok, err := c.Check(ctx, tid, ws, "access", acs.User(alice)); err != nil || ok {
		t.Fatalf("member, no role, not enabled: %v %v", ok, err)
	}
	_, err = c.Write(ctx, acs.PlatformTenant, []acs.Update{acs.Touch(platform, "platform_owner", acs.User(alice), time.Time{})}, "")
	if errors.Is(err, acs.ErrNotBound) || errors.Is(err, acs.ErrSubjectNotInTenant) || acs.Reason(err) != "EXPIRY_REQUIRED" {
		t.Fatalf("another refusal matched a typed one: %v", err)
	}
}
