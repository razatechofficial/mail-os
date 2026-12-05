package acs_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeacs"
)

const (
	tid     = "6f1c3c3e-6a38-4a8f-9a59-2b9d3b6a8a10"
	other   = "a4d1f7c2-0b8e-4c3a-9e57-1d2c3b4a5f60"
	console = "c0a5f1e2-7d3b-4e8a-8c19-5b6a7d8e9f01"
	bob     = "7b1e0c55-2f0d-4f43-9a3e-5d2c8e1f9b20"
	carol   = "3e9a1b77-4c2d-4b8f-a1e3-9f8d7c6b5a40"
	teamOps = "5d4c3b2a-1f0e-4d9c-8b7a-6f5e4d3c2b10"
)

// workspace is a fake ACS where MailOS is bound and enabled in tid, alice
// an admin member, bob a plain member, and teamOps (carol) in tid.
func workspace(t *testing.T) (*fakeacs.ACS, *acs.Workspace, *memTokens) {
	t.Helper()
	f, c := newClient(t)
	f.Bind(tid)
	f.Enable(tid, console)
	f.AddMember(tid, alice, fakeacs.Admin)
	f.AddMember(tid, bob, fakeacs.Member)
	f.AddMember(tid, carol, fakeacs.Member)
	f.AddTeam(teamOps, tid)
	f.AddTeamMember(teamOps, carol)
	tokens := &memTokens{m: map[string]string{}}
	return f, &acs.Workspace{Client: c, Product: console, Tokens: tokens}, tokens
}

func decide(t *testing.T, w *acs.Workspace, subject string, perm workspacerole.Permission) bool {
	t.Helper()
	ok, err := w.Decide(context.Background(), tid, subject, perm)
	if err != nil {
		t.Fatalf("%s %s: %v", subject, perm, err)
	}
	return ok
}

// A role allows exactly its row, within the workspace; a team grant
// reaches the team's members; the IAM admin holds manage_roles but no
// role permission; removing a role denies on the next request (AT-21,
// unit part).
func TestWorkspaceAllowDeny(t *testing.T) {
	f, w, _ := workspace(t)
	ctx := context.Background()
	if _, err := w.WriteRoles(ctx, tid, []acs.RoleHolding{
		{Role: workspacerole.Viewer, Subject: acs.User(bob)},
		{Role: workspacerole.Operator, Subject: acs.TeamMembers(teamOps)},
	}, nil, "grant-1"); err != nil {
		t.Fatal(err)
	}
	if !decide(t, w, bob, workspacerole.TemplatesRead) || decide(t, w, bob, workspacerole.TemplatesEdit) || decide(t, w, bob, workspacerole.ManageRoles) {
		t.Fatal("viewer")
	}
	if !decide(t, w, carol, workspacerole.MessagesSend) || decide(t, w, carol, workspacerole.AuditRead) {
		t.Fatal("team operator")
	}
	if decide(t, w, alice, workspacerole.Access) || !decide(t, w, alice, workspacerole.ManageRoles) {
		t.Fatal("IAM admin without a MailOS role")
	}
	caps, err := w.Capabilities(ctx, tid, carol)
	if err != nil || !slices.Equal(caps, workspacerole.PermissionsOf([]workspacerole.Role{workspacerole.Operator})) {
		t.Fatalf("capabilities: %v %v", caps, err)
	}
	caps, err = w.Capabilities(ctx, tid, alice)
	if err != nil || !slices.Equal(caps, []workspacerole.Permission{workspacerole.ManageRoles}) {
		t.Fatalf("admin capabilities: %v %v", caps, err)
	}
	if _, err := w.WriteRoles(ctx, tid, nil, []acs.RoleHolding{{Role: workspacerole.Viewer, Subject: acs.User(bob)}}, ""); err != nil {
		t.Fatal(err)
	}
	if decide(t, w, bob, workspacerole.TemplatesRead) {
		t.Fatal("a removed role still grants")
	}
	f.RemoveTeamMember(teamOps, carol)
	if decide(t, w, carol, workspacerole.MessagesSend) {
		t.Fatal("a person who left the team keeps its role")
	}
	h, err := w.Holdings(ctx, tid)
	if err != nil || len(h) != 1 || h[0].Role != workspacerole.Operator || h[0].Subject != acs.TeamMembers(teamOps) {
		t.Fatalf("holdings: %+v %v", h, err)
	}
}

// Not enabled is ErrNotEnabled; disabling MailOS denies the next request
// (AT-15, unit part); a tenant MailOS is not bound in is ErrNotEnabled and
// ErrNotBound; a person outside the tenant is ErrSubjectNotInTenant.
func TestWorkspaceNotEnabled(t *testing.T) {
	f, w, _ := workspace(t)
	ctx := context.Background()
	if _, err := w.WriteRoles(ctx, tid, []acs.RoleHolding{{Role: workspacerole.Admin, Subject: acs.User(bob)}}, nil, ""); err != nil {
		t.Fatal(err)
	}
	if !decide(t, w, bob, workspacerole.SettingsManage) {
		t.Fatal("admin")
	}
	f.Disable(tid, console)
	if _, err := w.Decide(ctx, tid, bob, workspacerole.SettingsManage); !errors.Is(err, acs.ErrNotEnabled) {
		t.Fatalf("disabled: %v", err)
	}
	if _, err := w.Capabilities(ctx, tid, bob); !errors.Is(err, acs.ErrNotEnabled) {
		t.Fatalf("disabled, capabilities: %v", err)
	}
	f.Enable(tid, console)
	if !decide(t, w, bob, workspacerole.SettingsManage) {
		t.Fatal("re-enabled")
	}

	_, err := w.Decide(ctx, other, bob, workspacerole.Access)
	if !errors.Is(err, acs.ErrNotEnabled) || !errors.Is(err, acs.ErrNotBound) || errors.Is(err, acs.ErrUnavailable) {
		t.Fatalf("not bound: %v", err)
	}
	if r := acs.RefusalOf(err); r != acs.RefusalNotBound {
		t.Fatalf("not bound, reason %q", r)
	}
	// Installed, its tenant.bind awaiting approval: still not bound (404),
	// not ACS refusing MailOS (503).
	f.Install(other)
	_, err = w.Decide(ctx, other, bob, workspacerole.Access)
	if !errors.Is(err, acs.ErrNotEnabled) || !errors.Is(err, acs.ErrNotBound) || errors.Is(err, acs.ErrUnavailable) {
		t.Fatalf("bind pending: %v", err)
	}
	if r := acs.RefusalOf(err); r != acs.RefusalNotBound {
		t.Fatalf("bind pending, reason %q", r)
	}
	f.Bind(other)
	f.AddMember(other, bob, fakeacs.Owner)
	_, err = w.Decide(ctx, other, bob, workspacerole.Access)
	if !errors.Is(err, acs.ErrNotEnabled) || errors.Is(err, acs.ErrNotBound) || acs.RefusalOf(err) != acs.RefusalNotEnabled {
		t.Fatalf("bound, not enabled: %v", err)
	}
	_, err = w.Decide(ctx, other, alice, workspacerole.Access)
	if !errors.Is(err, acs.ErrSubjectNotInTenant) || acs.RefusalOf(err) != acs.RefusalNotInWorkspace {
		t.Fatalf("not a member: %v", err)
	}
	// A role in tid reaches nothing in other.
	f.Enable(other, console)
	if ok, err := w.Decide(ctx, other, bob, workspacerole.SettingsManage); err != nil || ok {
		t.Fatalf("another workspace: %v %v", ok, err)
	}
}

// ACS down, a broken token store and a refusal of MailOS's own request
// are ErrUnavailable (503, never an allow); the refusal keeps its reason
// (AT-22, unit part).
func TestWorkspaceUnavailable(t *testing.T) {
	f, w, tokens := workspace(t)
	ctx := context.Background()
	f.SetUnavailable(true)
	if ok, err := w.Decide(ctx, tid, bob, workspacerole.Access); ok || !errors.Is(err, acs.ErrUnavailable) || acs.RefusalOf(err) != acs.RefusalUnavailable {
		t.Fatalf("down: %v %v", ok, err)
	}
	if _, err := w.Capabilities(ctx, tid, bob); !errors.Is(err, acs.ErrUnavailable) {
		t.Fatalf("down, capabilities: %v", err)
	}
	if _, err := w.WriteRoles(ctx, tid, []acs.RoleHolding{{Role: workspacerole.Viewer, Subject: acs.User(bob)}}, nil, ""); !errors.Is(err, acs.ErrUnavailable) {
		t.Fatalf("down, write: %v", err)
	}
	f.SetUnavailable(false)
	_, err := w.WriteRoles(ctx, tid, []acs.RoleHolding{{Role: workspacerole.Viewer, Subject: acs.Subject{Type: "service_account", ID: "s1"}}}, nil, "")
	if !errors.Is(err, acs.ErrUnavailable) || acs.Reason(err) != "INVALID_SUBJECT" || acs.RefusalOf(err) != acs.RefusalRefused {
		t.Fatalf("refused: %v", err)
	}
	tokens.err = errors.New("redis down")
	if ok, err := w.Decide(ctx, tid, bob, workspacerole.Access); ok || !errors.Is(err, acs.ErrUnavailable) {
		t.Fatalf("token store down: %v %v", ok, err)
	}
	for _, bad := range [][2]string{{"", bob}, {acs.PlatformTenant, bob}, {tid, ""}} {
		if _, err := w.Decide(ctx, bad[0], bad[1], workspacerole.Access); err == nil {
			t.Errorf("%q %q decided", bad[0], bad[1])
		}
	}
}

// The structure is written once, on the first decision, and again only
// when it may be gone; rewriting it changes nothing.
func TestWorkspaceEnsureIdempotent(t *testing.T) {
	f, w, _ := workspace(t)
	now := time.Now()
	w.Now = func() time.Time { return now }
	ctx := context.Background()
	want := []string{
		"mailos/workspace:" + tid + "/" + tid + "#enablement@product_enablement:" + tid + "_" + console,
		"mailos/workspace:" + tid + "/" + tid + "#tenant@tenant:" + tid,
	}
	if _, err := w.Decide(ctx, tid, bob, workspacerole.Access); err != nil {
		t.Fatal(err)
	}
	if got := f.Relationships(); !slices.Equal(got, want) {
		t.Fatalf("structure: %v", got)
	}
	writes := func() int {
		n := 0
		for _, c := range f.Calls() {
			if c == "WriteRelationships "+tid {
				n++
			}
		}
		return n
	}
	if writes() != 1 {
		t.Fatalf("%d writes", writes())
	}
	f.Disable(tid, console)
	for range 3 {
		if _, err := w.Decide(ctx, tid, bob, workspacerole.Access); !errors.Is(err, acs.ErrNotEnabled) {
			t.Fatal(err)
		}
	}
	if writes() != 1 {
		t.Fatalf("not enabled rewrote the structure: %d writes", writes())
	}
	now = now.Add(6 * time.Minute)
	if _, err := w.Decide(ctx, tid, bob, workspacerole.Access); !errors.Is(err, acs.ErrNotEnabled) {
		t.Fatalf("not enabled after the TTL: %v", err)
	}
	f.Enable(tid, console)
	if err := w.Ensure(ctx, tid); err != nil {
		t.Fatal(err)
	}
	if err := w.Ensure(ctx, tid); err != nil {
		t.Fatal(err)
	}
	if got := f.Relationships(); !slices.Equal(got, want) {
		t.Fatalf("after rewrites: %v", got)
	}
	if err := (&acs.Workspace{Client: w.Client}).Ensure(ctx, tid); err == nil {
		t.Fatal("no product")
	}
}

// Every check and read in a workspace asks for data at least as fresh as
// the workspace's last write, so a grant or removal is seen at once.
func TestWorkspaceFreshAfterWrite(t *testing.T) {
	f, w, tokens := workspace(t)
	ctx := context.Background()
	tok, err := w.WriteRoles(ctx, tid, []acs.RoleHolding{{Role: workspacerole.Auditor, Subject: acs.User(bob)}}, nil, "k")
	if err != nil || tok == "" || tokens.m["workspace:"+tid] != tok {
		t.Fatalf("token %q %v %v", tok, err, tokens.m)
	}
	before := len(f.Freshness())
	if !decide(t, w, bob, workspacerole.AuditExport) {
		t.Fatal("auditor")
	}
	// The first decision wrote the structure, which is newer still.
	newest := tokens.m["workspace:"+tid]
	if newest == tok {
		t.Fatal("the structure's write was not remembered")
	}
	if _, err := w.Holdings(ctx, tid); err != nil {
		t.Fatal(err)
	}
	got := f.Freshness()[before:]
	if len(got) != 3 || got[0] != tok || got[1] != newest || got[2] != newest {
		t.Fatalf("freshness %v (write %s, structure %s)", got, tok, newest)
	}
	// A replay of the same write answers the first token.
	again, err := w.WriteRoles(ctx, tid, []acs.RoleHolding{{Role: workspacerole.Auditor, Subject: acs.User(bob)}}, nil, "k")
	if err != nil || again != tok {
		t.Fatalf("replay %q %v", again, err)
	}
	if _, err := w.WriteRoles(ctx, tid, nil, nil, ""); err == nil {
		t.Fatal("an empty write")
	}
}

// DecideEach answers access and a route's permission in one CheckBulk.
func TestWorkspaceDecideEach(t *testing.T) {
	f, w, _ := workspace(t)
	ctx := context.Background()
	if _, err := w.WriteRoles(ctx, tid, []acs.RoleHolding{{Role: workspacerole.Viewer, Subject: acs.User(bob)}}, nil, "grant-each"); err != nil {
		t.Fatal(err)
	}
	// The first decision writes the workspace's structure once (Ensure).
	if _, err := w.DecideEach(ctx, tid, bob, []workspacerole.Permission{workspacerole.Access}); err != nil {
		t.Fatal(err)
	}
	before := len(f.Calls())
	got, err := w.DecideEach(ctx, tid, bob, []workspacerole.Permission{workspacerole.Access, workspacerole.TemplatesRead, workspacerole.TemplatesEdit})
	if err != nil || !slices.Equal(got, []bool{true, true, false}) {
		t.Fatalf("viewer: %v %v", got, err)
	}
	if calls := f.Calls()[before:]; len(calls) != 1 || calls[0] != "CheckBulk "+tid {
		t.Fatalf("calls %v", calls)
	}
	if _, err := w.DecideEach(ctx, tid, bob, nil); err == nil {
		t.Fatal("no permission accepted")
	}
}
