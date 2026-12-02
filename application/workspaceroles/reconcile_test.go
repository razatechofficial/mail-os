package workspaceroles_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/razatechofficial/mail-os/application/workspaceroles"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
)

func backfilled(t *testing.T) (*acs.Workspace, workspaceroles.Snapshot, workspaceroles.Plan, string) {
	t.Helper()
	s := snapshot()
	_, ws := seed(t, s)
	p, err := workspaceroles.NewPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	m, err := workspaceroles.Backfill{Workspace: ws}.Run(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	return ws, s, p, m.ZedToken
}

func kinds(r workspaceroles.Report) map[string][]string {
	out := map[string][]string{}
	for _, row := range r.Rows {
		out[row.Kind] = append(out[row.Kind], row.Name+"@"+row.UserUUID)
	}
	return out
}

// Right after the backfill ACS equals today: no difference either way,
// person by person and permission by permission; the excluded rows are
// carried for the owner.
func TestReconcileClean(t *testing.T) {
	ws, s, p, tok := backfilled(t)
	rep, err := workspaceroles.Reconcile{Workspace: ws}.Run(context.Background(), s, p, tok)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Pass() || rep.People != len(s.Members) || rep.ZedToken != tok {
		t.Fatalf("report %+v", rep)
	}
	k := kinds(rep)
	if len(k[workspaceroles.KindExcludedUnassigned]) != 3 || len(k[workspaceroles.KindExcludedOrgScoped]) != 1 {
		t.Fatalf("excluded rows %v", k)
	}
	var buf bytes.Buffer
	if err := workspaceroles.WriteCSV(&buf, rep.Rows); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSpace(buf.String()), "\n"); lines[0] != "kind,name,user_uuid,detail" || len(lines) != len(rep.Rows)+1 {
		t.Fatalf("csv %q", buf.String())
	}
}

// Drift injected into ACS is reported both ways: a lost tuple as
// missing_in_acs (and the permissions it carried as check_missing), a
// tuple for an unassigned holder and a team tuple reaching an unassigned
// member as extra_in_acs (and check_extra).
func TestReconcileReportsDrift(t *testing.T) {
	ws, s, p, _ := backfilled(t)
	ctx := context.Background()
	tok, err := ws.WriteRoles(ctx, tenant,
		[]acs.RoleHolding{
			{Role: workspacerole.Viewer, Subject: acs.User(dave)},
			{Role: workspacerole.Operator, Subject: acs.TeamMembers(teamB)},
		},
		[]acs.RoleHolding{{Role: workspacerole.Admin, Subject: acs.User(alice)}}, "")
	if err != nil {
		t.Fatal(err)
	}
	rep, err := workspaceroles.Reconcile{Workspace: ws}.Run(ctx, s, p, tok)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Pass() {
		t.Fatal("drift passed")
	}
	k := kinds(rep)
	if got := k[workspaceroles.KindMissing]; len(got) != 1 || got[0] != "admin@"+alice {
		t.Errorf("missing %v", got)
	}
	if got := k[workspaceroles.KindExtra]; len(got) != 2 || got[0] != "operator@"+hank || got[1] != "viewer@"+dave {
		t.Errorf("extra %v", got)
	}
	adminOnly := len(workspacerole.PermissionsOf([]workspacerole.Role{workspacerole.Admin}))
	if rep.Missing != 1 || rep.Extra != 2 {
		t.Errorf("counts %d %d", rep.Missing, rep.Extra)
	}
	checkMissing, checkExtra := 0, 0
	for _, r := range rep.Rows {
		switch {
		case r.Kind == workspaceroles.KindCheckMissing && r.UserUUID == alice:
			checkMissing++
		case r.Kind == workspaceroles.KindCheckExtra && (r.UserUUID == dave || r.UserUUID == hank):
			checkExtra++
		case r.Kind == workspaceroles.KindCheckMissing || r.Kind == workspaceroles.KindCheckExtra:
			t.Errorf("unexpected %+v", r)
		}
	}
	viewer := len(workspacerole.PermissionsOf([]workspacerole.Role{workspacerole.Viewer}))
	operator := len(workspacerole.PermissionsOf([]workspacerole.Role{workspacerole.Operator}))
	if checkMissing != adminOnly || checkExtra != viewer+operator || rep.CheckMismatches != adminOnly+viewer+operator {
		t.Errorf("check rows: missing %d (want %d), extra %d (want %d)", checkMissing, adminOnly, checkExtra, viewer+operator)
	}
}

// The IAM owner holds manage_roles and nothing else; a member the
// snapshot gives no tenant role for is not compared on manage_roles.
func TestReconcileManageRoles(t *testing.T) {
	ws, s, p, tok := backfilled(t)
	got, err := ws.Capabilities(context.Background(), tenant, owner)
	if err != nil || len(got) != 1 || got[0] != workspacerole.ManageRoles {
		t.Fatalf("owner: %v %v", got, err)
	}
	s.Members[len(s.Members)-1].Role = ""
	rep, err := workspaceroles.Reconcile{Workspace: ws}.Run(context.Background(), s, p, tok)
	if err != nil || !rep.Pass() {
		t.Fatalf("%+v %v", rep, err)
	}
	s.Members[0].Role = "admin" // alice is no IAM admin in ACS
	rep, err = workspaceroles.Reconcile{Workspace: ws}.Run(context.Background(), s, p, tok)
	if err != nil || rep.Pass() || rep.CheckMismatches != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
}

// A moment of ACS being unavailable (or over quota) mid-run is waited out;
// one that lasts fails the run, never passes it.
func TestReconcileRetries(t *testing.T) {
	s := snapshot()
	f, ws := seed(t, s)
	p, _ := workspaceroles.NewPlan(s)
	m, err := workspaceroles.Backfill{Workspace: ws}.Run(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	f.SetUnavailable(true)
	time.AfterFunc(300*time.Millisecond, func() { f.SetUnavailable(false) })
	rc := workspaceroles.Reconcile{Workspace: ws, Retry: workspaceroles.Retry{Attempts: 8, Wait: 50 * time.Millisecond}}
	rep, err := rc.Run(context.Background(), s, p, m.ZedToken)
	if err != nil || !rep.Pass() {
		t.Fatalf("%+v %v", rep, err)
	}
	f.SetUnavailable(true)
	rc.Retry = workspaceroles.Retry{Attempts: 2, Wait: time.Millisecond}
	if _, err := rc.Run(context.Background(), s, p, m.ZedToken); !errors.Is(err, acs.ErrUnavailable) {
		t.Fatalf("down: %v", err)
	}
}
