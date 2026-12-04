//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeacs"
)

// The migration tools end to end, as an operator runs them: the built
// workspace-roles-backfill and authz-reconcile binaries against an ACS
// (the fake, over loopback gRPC, with an IAM token endpoint) seeded with
// the IAM's side of a snapshot in the IAM's own JSON shapes. A dry run
// writes nothing; the backfill writes only effective holders; the
// reconciliation then reports zero missing_in_acs and extra_in_acs; drift
// fails it; the undo removes what the backfill wrote.
func TestWorkspaceRolesMigrationTools(t *testing.T) {
	const (
		tenant  = "6f1c3c3e-6a38-4a8f-9a59-2b9d3b6a8a10"
		console = "c0a5f1e2-7d3b-4e8a-8c19-5b6a7d8e9f01"
		org     = "0a0a0a0a-1111-4222-8333-444444444444"
		rAdmin  = "10000000-0000-4000-8000-000000000001"
		rOper   = "10000000-0000-4000-8000-000000000002"
		rView   = "10000000-0000-4000-8000-000000000003"
		team    = "20000000-0000-4000-8000-00000000000a"
		alice   = "30000000-0000-4000-8000-000000000001" // admin, assigned
		bob     = "30000000-0000-4000-8000-000000000002" // admin, unassigned
		carol   = "30000000-0000-4000-8000-000000000003" // operator through the team
		dan     = "30000000-0000-4000-8000-000000000004" // viewer on the organization
		owner   = "30000000-0000-4000-8000-000000000005" // IAM owner, no MailOS role
	)
	dir := t.TempDir()
	bins := buildTools(t, dir)

	f := fakeacs.New()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	f.Register(srv)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "acs-test-token", "expires_in": 300})
	}))
	t.Cleanup(tokens.Close)
	env := append(os.Environ(), "ACS_ENDPOINT="+lis.Addr().String(), "ACS_TOKEN_URL="+tokens.URL, "ACS_CLIENT_ID=mailos-acs", "ACS_INSECURE=true", "ACS_TIMEOUT=3s")

	f.Bind(tenant)
	f.Enable(tenant, console)
	for _, u := range []string{alice, bob, carol, dan} {
		f.AddMember(tenant, u, fakeacs.Member)
	}
	f.AddMember(tenant, owner, fakeacs.Owner)
	f.AddTeam(team, tenant)
	f.AddTeamMember(team, carol)

	// The snapshot as the runbook assembles it: SQL rows and the IAM's
	// role-assignment JSON (role_name included).
	snapshot := map[string]any{
		"tenant_id": tenant, "console_application_id": console, "taken_at": time.Now().UTC().Format(time.RFC3339),
		"roles": []map[string]string{
			{"role_id": rAdmin, "name": "mailos_admin", "resource_type": "tenant", "resource_id": tenant},
			{"role_id": rOper, "name": "mailos_operator", "resource_type": "tenant", "resource_id": tenant},
			{"role_id": rView, "name": "mailos_viewer", "resource_type": "organization", "resource_id": org},
		},
		"grants": []map[string]string{
			{"grant_id": "40000000-0000-4000-8000-000000000001", "role_id": rAdmin, "role_name": "mailos_admin", "resource_type": "tenant", "resource_id": tenant, "user_uuid": alice},
			{"grant_id": "40000000-0000-4000-8000-000000000002", "role_id": rAdmin, "role_name": "mailos_admin", "resource_type": "tenant", "resource_id": tenant, "user_uuid": bob},
			{"grant_id": "40000000-0000-4000-8000-000000000003", "role_id": rOper, "role_name": "mailos_operator", "resource_type": "tenant", "resource_id": tenant, "team_uuid": team},
			{"grant_id": "40000000-0000-4000-8000-000000000004", "role_id": rView, "role_name": "mailos_viewer", "resource_type": "organization", "resource_id": org, "user_uuid": dan},
		},
		"assignments":  []map[string]string{{"user_uuid": alice}, {"team_uuid": team}, {"user_uuid": dan}},
		"members":      []map[string]string{{"user_uuid": alice}, {"user_uuid": bob}, {"user_uuid": carol}, {"user_uuid": dan}, {"user_uuid": owner, "role": "owner"}},
		"team_members": []map[string]string{{"team_uuid": team, "user_uuid": carol}},
		"org_members":  []map[string]string{{"organization_uuid": org, "user_uuid": dan}},
	}
	snap := filepath.Join(dir, "snapshot.json")
	raw, _ := json.Marshal(snapshot)
	if err := os.WriteFile(snap, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest, plan, report := filepath.Join(dir, "manifest.json"), filepath.Join(dir, "plan.csv"), filepath.Join(dir, "report.csv")

	// Dry run: the plan, nothing written.
	if code, out := runTool(t, env, bins["workspace-roles-backfill"], "-snapshot", snap, "-plan", plan); code != 0 {
		t.Fatalf("dry run: %d %s", code, out)
	}
	if rows := readRows(t, plan); count(rows, "write") != 2 || count(rows, "excluded_unassigned") != 1 || count(rows, "excluded_org_scoped") != 1 {
		t.Fatalf("plan %v", rows)
	}
	if rels := f.Relationships(); len(rels) != 0 {
		t.Fatalf("a dry run wrote %v", rels)
	}

	// Backfill, then reconcile: zero differences.
	if code, out := runTool(t, env, bins["workspace-roles-backfill"], "-snapshot", snap, "-apply", "-manifest", manifest); code != 0 {
		t.Fatalf("backfill: %d %s", code, out)
	}
	want := []string{
		"mailos/workspace:" + tenant + "/" + tenant + "#admin@user:" + alice,
		"mailos/workspace:" + tenant + "/" + tenant + "#enablement@product_enablement:" + tenant + "_" + console,
		"mailos/workspace:" + tenant + "/" + tenant + "#operator@team:" + team + "#member",
		"mailos/workspace:" + tenant + "/" + tenant + "#tenant@tenant:" + tenant,
	}
	if got := f.Relationships(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("ACS after the backfill:\n%s", strings.Join(got, "\n"))
	}
	code, out := runTool(t, env, bins["authz-reconcile"], "-snapshot", snap, "-manifest", manifest, "-out", report)
	rows := readRows(t, report)
	if code != 0 || count(rows, "missing_in_acs") != 0 || count(rows, "extra_in_acs") != 0 || count(rows, "check_missing")+count(rows, "check_extra") != 0 ||
		!strings.Contains(out, "reconcile PASS") || !strings.Contains(out, "missing_in_acs=0 extra_in_acs=0 check_mismatches=0") {
		t.Fatalf("reconcile: %d %s %v", code, out, rows)
	}

	// Drift in ACS fails the reconciliation, both ways.
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ws := &acs.Workspace{Client: acs.New(conn, 3*time.Second), Product: console}
	tok, err := ws.WriteRoles(context.Background(), tenant,
		[]acs.RoleHolding{{Role: workspacerole.Viewer, Subject: acs.User(bob)}},
		[]acs.RoleHolding{{Role: workspacerole.Admin, Subject: acs.User(alice)}}, "")
	if err != nil {
		t.Fatal(err)
	}
	code, out = runTool(t, env, bins["authz-reconcile"], "-snapshot", snap, "-zedtoken", tok, "-out", report)
	rows = readRows(t, report)
	if code != 1 || count(rows, "missing_in_acs") != 1 || count(rows, "extra_in_acs") != 1 || !strings.Contains(out, "reconcile FAIL") {
		t.Fatalf("drift: %d %s %v", code, out, rows)
	}

	// The undo removes the backfill's tuples; the structure, which grants
	// nothing alone, stays.
	if code, out := runTool(t, env, bins["workspace-roles-backfill"], "-undo", manifest); code != 0 {
		t.Fatalf("undo: %d %s", code, out)
	}
	if got := f.Relationships(); len(got) != 3 || !strings.Contains(strings.Join(got, "\n"), "#viewer@user:"+bob) {
		t.Fatalf("after undo: %v", got)
	}

	// Usage errors and an unreachable ACS are refused, not silently passed.
	if code, _ := runTool(t, env, bins["authz-reconcile"], "-snapshot", snap); code != 2 {
		t.Fatalf("no token: %d", code)
	}
	down := append(os.Environ(), "ACS_ENDPOINT=127.0.0.1:1", "ACS_TOKEN_URL="+tokens.URL, "ACS_CLIENT_ID=mailos-acs", "ACS_INSECURE=true", "ACS_TIMEOUT=500ms")
	if code, _ := runTool(t, down, bins["authz-reconcile"], "-snapshot", snap, "-manifest", manifest); code != 1 {
		t.Fatalf("ACS down: %d", code)
	}
	remote := append(os.Environ(), "ACS_ENDPOINT=acs.example:9090", "ACS_TOKEN_URL="+tokens.URL, "ACS_CLIENT_ID=mailos-acs", "ACS_INSECURE=true")
	if code, _ := runTool(t, remote, bins["workspace-roles-backfill"], "-snapshot", snap, "-apply", "-manifest", manifest); code != 2 {
		t.Fatalf("plaintext to a remote ACS: %d", code)
	}
}

func buildTools(t *testing.T, dir string) map[string]string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..")
	out := map[string]string{}
	for _, name := range []string{"workspace-roles-backfill", "authz-reconcile"} {
		bin := filepath.Join(dir, name)
		cmd := exec.Command("go", "build", "-o", bin, "./cmd/"+name)
		cmd.Dir = root
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", name, err, b)
		}
		out[name] = bin
	}
	return out
}

func runTool(t *testing.T, env []string, bin string, args ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, buf.String()
	case errors.As(err, &exit):
		return exit.ExitCode(), buf.String()
	}
	t.Fatalf("%s: %v", bin, err)
	return -1, ""
}

func readRows(t *testing.T, name string) [][]string {
	t.Helper()
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil || len(rows) == 0 || strings.Join(rows[0], ",") != "kind,name,user_uuid,detail" {
		t.Fatalf("csv %s: %v", name, err)
	}
	return rows[1:]
}

func count(rows [][]string, kind string) int {
	n := 0
	for _, r := range rows {
		if r[0] == kind {
			n++
		}
	}
	return n
}
