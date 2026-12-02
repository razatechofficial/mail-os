package workspaceroles_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/razatechofficial/mail-os/application/workspaceroles"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeacs"
)

// IDs of the seeded workspace.
const (
	tenant  = "6f1c3c3e-6a38-4a8f-9a59-2b9d3b6a8a10"
	console = "c0a5f1e2-7d3b-4e8a-8c19-5b6a7d8e9f01"
	org     = "0a0a0a0a-1111-4222-8333-444444444444"

	roleAdmin    = "10000000-0000-4000-8000-000000000001"
	roleOperator = "10000000-0000-4000-8000-000000000002"
	roleOrgView  = "10000000-0000-4000-8000-000000000003"
	roleSender   = "10000000-0000-4000-8000-000000000004"
	roleViewer   = "10000000-0000-4000-8000-000000000005"

	teamA = "20000000-0000-4000-8000-00000000000a" // all assigned
	teamB = "20000000-0000-4000-8000-00000000000b" // one unassigned

	alice = "30000000-0000-4000-8000-000000000001" // admin, assigned directly
	dave  = "30000000-0000-4000-8000-000000000002" // admin, not assigned
	carol = "30000000-0000-4000-8000-000000000003" // team A, assigned through team A
	erin  = "30000000-0000-4000-8000-000000000004" // team A, assigned through the organization
	frank = "30000000-0000-4000-8000-000000000005" // viewer on the organization only
	gina  = "30000000-0000-4000-8000-000000000006" // team B, assigned directly
	hank  = "30000000-0000-4000-8000-000000000007" // team B, not assigned
	ivan  = "30000000-0000-4000-8000-000000000008" // admin, not a member
	judy  = "30000000-0000-4000-8000-000000000009" // viewer, assignment expired
	owner = "30000000-0000-4000-8000-00000000000f" // IAM owner, no MailOS role
)

func snapshot() workspaceroles.Snapshot {
	at := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	expired := at.Add(-time.Hour)
	return workspaceroles.Snapshot{
		TenantID: tenant, ConsoleApplicationID: console, TakenAt: at,
		Roles: []workspaceroles.IAMRole{
			{RoleID: roleAdmin, Name: "mailos_admin", ResourceType: "tenant", ResourceID: tenant},
			{RoleID: roleOperator, Name: "mailos_operator", ResourceType: "tenant", ResourceID: tenant},
			{RoleID: roleViewer, Name: "mailos_viewer", ResourceType: "tenant", ResourceID: tenant},
			{RoleID: roleOrgView, Name: "mailos_viewer", ResourceType: "organization", ResourceID: org},
			{RoleID: roleSender, Name: "mailos_sender", ResourceType: "tenant", ResourceID: tenant},
		},
		Grants: []workspaceroles.Grant{
			{GrantID: "g1", RoleID: roleAdmin, ResourceType: "tenant", ResourceID: tenant, UserUUID: alice},
			{GrantID: "g2", RoleID: roleAdmin, ResourceType: "tenant", ResourceID: tenant, UserUUID: dave},
			{GrantID: "g3", RoleID: roleOperator, ResourceType: "tenant", ResourceID: tenant, TeamUUID: teamA},
			{GrantID: "g4", RoleID: roleOrgView, ResourceType: "organization", ResourceID: org, UserUUID: frank},
			{GrantID: "g5", RoleID: roleOperator, ResourceType: "tenant", ResourceID: tenant, TeamUUID: teamB},
			{GrantID: "g6", RoleID: roleAdmin, ResourceType: "tenant", ResourceID: tenant, UserUUID: ivan},
			{GrantID: "g7", RoleID: roleViewer, ResourceType: "tenant", ResourceID: tenant, UserUUID: judy},
			{GrantID: "g8", RoleID: roleSender, ResourceType: "tenant", ResourceID: tenant, UserUUID: alice},
			{GrantID: "g9", RoleID: "10000000-0000-4000-8000-0000000000ff", ResourceType: "tenant", ResourceID: tenant, UserUUID: alice},
		},
		Assignments: []workspaceroles.Assignment{
			{UserUUID: alice}, {TeamUUID: teamA}, {OrganizationUUID: org}, {UserUUID: gina}, {UserUUID: ivan},
			{UserUUID: judy, ExpiresAt: &expired},
		},
		Members: []workspaceroles.Member{
			{UserUUID: alice, Role: "member"}, {UserUUID: dave}, {UserUUID: carol}, {UserUUID: erin}, {UserUUID: frank},
			{UserUUID: gina}, {UserUUID: hank}, {UserUUID: judy}, {UserUUID: owner, Role: "owner"},
		},
		TeamMembers: []workspaceroles.TeamMember{
			{TeamUUID: teamA, UserUUID: carol}, {TeamUUID: teamA, UserUUID: erin},
			{TeamUUID: teamB, UserUUID: gina}, {TeamUUID: teamB, UserUUID: hank},
		},
		OrgMembers: []workspaceroles.OrgMember{{OrganizationUUID: org, UserUUID: erin}},
	}
}

// seed is a fake ACS with the IAM's side of the snapshot: MailOS bound and
// enabled, the memberships and the teams.
func seed(t *testing.T, s workspaceroles.Snapshot) (*fakeacs.ACS, *acs.Workspace) {
	t.Helper()
	f, conn := fakeacs.Dial(t)
	f.Bind(s.TenantID)
	f.Enable(s.TenantID, s.ConsoleApplicationID)
	for _, m := range s.Members {
		role := m.Role
		if role == "" {
			role = fakeacs.Member
		}
		f.AddMember(s.TenantID, m.UserUUID, role)
	}
	for _, m := range s.TeamMembers {
		f.AddTeam(m.TeamUUID, s.TenantID)
		f.AddTeamMember(m.TeamUUID, m.UserUUID)
	}
	return f, &acs.Workspace{Client: acs.New(conn, time.Second), Product: s.ConsoleApplicationID}
}

func rows(p []workspaceroles.Row, kind string) []string {
	var out []string
	for _, r := range p {
		if r.Kind == kind {
			out = append(out, r.Name+"@"+r.UserUUID)
		}
	}
	return out
}

// Only effective holders are written: team grants as team#member when
// every member is assigned, otherwise the assigned members one by one;
// organization-scoped, unassigned and non-member holders are left out and
// reported; unknown mailos_ roles are noted.
func TestPlan(t *testing.T) {
	p, err := workspaceroles.NewPlan(snapshot())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, h := range p.Writes {
		s := string(h.Role) + "@" + h.Subject.Type + ":" + h.Subject.ID
		if h.Subject.Relation != "" {
			s += "#" + h.Subject.Relation
		}
		got = append(got, s)
	}
	want := []string{"admin@user:" + alice, "operator@team:" + teamA + "#member", "operator@user:" + gina}
	if !slices.Equal(got, want) {
		t.Fatalf("writes %v", got)
	}
	if r := rows(p.Rows, workspaceroles.KindExcludedUnassigned); !slices.Equal(r, []string{"admin@" + dave, "operator@" + hank, "viewer@" + judy}) {
		t.Errorf("unassigned %v", r)
	}
	if r := rows(p.Rows, workspaceroles.KindExcludedOrgScoped); !slices.Equal(r, []string{"viewer@" + frank}) {
		t.Errorf("org scoped %v", r)
	}
	if r := rows(p.Rows, workspaceroles.KindExcludedNotMember); !slices.Equal(r, []string{"admin@" + ivan}) {
		t.Errorf("not member %v", r)
	}
	if r := rows(p.Rows, workspaceroles.KindTeamExpanded); len(r) != 1 {
		t.Errorf("team expanded %v", r)
	}
	if r := rows(p.Rows, workspaceroles.KindUnknownRole); !slices.Equal(r, []string{"mailos_sender@"}) {
		t.Errorf("unknown %v", r)
	}
	today := map[workspacerole.Role][]string{}
	for role, users := range p.Today {
		for u := range users {
			today[role] = append(today[role], u)
		}
		slices.Sort(today[role])
	}
	if len(today) != 2 || !slices.Equal(today[workspacerole.Admin], []string{alice}) || !slices.Equal(today[workspacerole.Operator], []string{carol, erin, gina}) {
		t.Fatalf("today %v", today)
	}
}

func TestSnapshotValidate(t *testing.T) {
	for name, mutate := range map[string]func(*workspaceroles.Snapshot){
		"tenant":        func(s *workspaceroles.Snapshot) { s.TenantID = "x" },
		"console":       func(s *workspaceroles.Snapshot) { s.ConsoleApplicationID = "" },
		"taken_at":      func(s *workspaceroles.Snapshot) { s.TakenAt = time.Time{} },
		"other tenant":  func(s *workspaceroles.Snapshot) { s.Roles[0].ResourceID = org },
		"not mailos":    func(s *workspaceroles.Snapshot) { s.Roles[0].Name = "admin" },
		"grant subject": func(s *workspaceroles.Snapshot) { s.Grants[0].TeamUUID = teamA },
		"grant tenant":  func(s *workspaceroles.Snapshot) { s.Grants[0].ResourceID = org },
		"assignment":    func(s *workspaceroles.Snapshot) { s.Assignments[0].TeamUUID = teamA },
	} {
		s := snapshot()
		mutate(&s)
		if _, err := workspaceroles.NewPlan(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The backfill writes the structure and the plan with idempotency keys; a
// rerun changes nothing; the undo removes exactly what it wrote.
func TestBackfillIdempotentAndUndo(t *testing.T) {
	s := snapshot()
	f, ws := seed(t, s)
	p, err := workspaceroles.NewPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	b := workspaceroles.Backfill{Workspace: ws}
	ctx := context.Background()
	m, err := b.Run(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Batches) != 1 || len(m.Batches[0].Tuples) != 3 || m.ZedToken == "" || m.Batches[0].IdempotencyKey == "" {
		t.Fatalf("manifest %+v", m)
	}
	first := f.Relationships()
	if len(first) != 5 {
		t.Fatalf("relationships %v", first)
	}
	again, err := b.Run(ctx, p)
	if err != nil || again.Batches[0].IdempotencyKey != m.Batches[0].IdempotencyKey || again.ZedToken != m.ZedToken {
		t.Fatalf("rerun %+v %v", again, err)
	}
	if !slices.Equal(f.Relationships(), first) {
		t.Fatal("rerun changed ACS")
	}
	// A tuple lost since is not rewritten by a retry of the same snapshot
	// (ACS replays the key), and is by a fresh snapshot.
	if _, err := ws.WriteRoles(ctx, tenant, nil, []acs.RoleHolding{{Role: workspacerole.Admin, Subject: acs.User(alice)}}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Run(ctx, p); err != nil || len(f.Relationships()) != 4 {
		t.Fatalf("retry rewrote: %v %v", f.Relationships(), err)
	}
	s.TakenAt = s.TakenAt.Add(time.Hour)
	fresh, err := workspaceroles.NewPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := b.Run(ctx, fresh)
	if err != nil || m2.Batches[0].IdempotencyKey == m.Batches[0].IdempotencyKey || !slices.Equal(f.Relationships(), first) {
		t.Fatalf("fresh snapshot: %v %v", f.Relationships(), err)
	}
	if _, _, err := b.Undo(ctx, m); err != nil {
		t.Fatal(err)
	}
	if got := f.Relationships(); len(got) != 2 {
		t.Fatalf("after undo: %v", got)
	}
	if _, err := workspaceroles.ParseTuple("admin@user:x"); err == nil {
		t.Fatal("bad tuple parsed")
	}
}

// More than one write's worth is split into batches, each with its key.
func TestBackfillBatches(t *testing.T) {
	s := snapshot()
	s.Grants, s.Assignments = nil, nil
	for i := range 250 {
		u := fmt.Sprintf("40000000-0000-4000-8000-%012d", i)
		s.Members = append(s.Members, workspaceroles.Member{UserUUID: u})
		s.Assignments = append(s.Assignments, workspaceroles.Assignment{UserUUID: u})
		s.Grants = append(s.Grants, workspaceroles.Grant{GrantID: u, RoleID: roleViewer, ResourceType: "tenant", ResourceID: tenant, UserUUID: u})
	}
	f, ws := seed(t, s)
	p, err := workspaceroles.NewPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	m, err := workspaceroles.Backfill{Workspace: ws}.Run(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Batches) != 3 || len(m.Batches[2].Tuples) != 50 || m.Batches[0].IdempotencyKey == m.Batches[1].IdempotencyKey {
		t.Fatalf("batches %d", len(m.Batches))
	}
	if n := len(f.Relationships()); n != 252 {
		t.Fatalf("%d relationships", n)
	}
}

// Not enabled: nothing is written.
func TestBackfillNotEnabled(t *testing.T) {
	s := snapshot()
	f, ws := seed(t, s)
	f.Disable(tenant, console)
	p, _ := workspaceroles.NewPlan(s)
	if _, err := (workspaceroles.Backfill{Workspace: ws}).Run(context.Background(), p); !errors.Is(err, acs.ErrNotEnabled) {
		t.Fatalf("not enabled: %v", err)
	}
	if got := f.Relationships(); len(got) != 0 {
		t.Fatalf("wrote %v", got)
	}
	ws.Product = "other"
	if _, err := (workspaceroles.Backfill{Workspace: ws}).Run(context.Background(), p); err == nil {
		t.Fatal("another console application")
	}
}

// ACS refuses deleting the tuple of someone who has left the workspace:
// the undo deletes the rest one by one and reports what it kept.
func TestUndoKeepsDepartedHolders(t *testing.T) {
	s := snapshot()
	f, ws := seed(t, s)
	p, _ := workspaceroles.NewPlan(s)
	b := workspaceroles.Backfill{Workspace: ws}
	ctx := context.Background()
	m, err := b.Run(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	f.RemoveMember(tenant, alice)
	_, left, err := b.Undo(ctx, m)
	if err != nil || len(left) != 1 || left[0] != "admin@user:"+alice {
		t.Fatalf("undo: %v %v", left, err)
	}
	if got := f.Relationships(); len(got) != 3 || !strings.Contains(strings.Join(got, " "), "#admin@user:"+alice) {
		t.Fatalf("after undo: %v", got)
	}
}

// ACS unavailable for a moment (down, or over its quota) is waited out;
// a refusal is not retried.
func TestBackfillRetries(t *testing.T) {
	s := snapshot()
	f, ws := seed(t, s)
	p, _ := workspaceroles.NewPlan(s)
	f.SetUnavailable(true)
	time.AfterFunc(300*time.Millisecond, func() { f.SetUnavailable(false) })
	b := workspaceroles.Backfill{Workspace: ws, Retry: workspaceroles.Retry{Attempts: 8, Wait: 50 * time.Millisecond}}
	if _, err := b.Run(context.Background(), p); err != nil {
		t.Fatalf("not retried: %v", err)
	}
	f.SetUnavailable(true)
	if _, err := (workspaceroles.Backfill{Workspace: ws, Retry: workspaceroles.Retry{Attempts: 2, Wait: time.Millisecond}}).Run(context.Background(), p); !errors.Is(err, acs.ErrUnavailable) {
		t.Fatalf("gave up with %v", err)
	}
	f.SetUnavailable(false)
	before := len(f.Calls())
	f.Disable(tenant, console)
	if _, err := (workspaceroles.Backfill{Workspace: &acs.Workspace{Client: ws.Client, Product: console}, Retry: workspaceroles.Retry{Attempts: 5, Wait: time.Millisecond}}).Run(context.Background(), p); !errors.Is(err, acs.ErrNotEnabled) {
		t.Fatalf("not enabled: %v", err)
	}
	if n := len(f.Calls()) - before; n != 1 {
		t.Fatalf("a refusal was retried: %d calls", n)
	}
}
