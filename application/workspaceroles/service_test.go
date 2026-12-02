package workspaceroles_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/razatechofficial/mail-os/application/workspaceroles"
	"github.com/razatechofficial/mail-os/domain/access"
	domaintenant "github.com/razatechofficial/mail-os/domain/tenant"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeacs"
	apperrors "github.com/razatechofficial/mail-os/pkg/errors"
)

const svcTenant = "7f1c3c3e-6a38-4a8f-9a59-2b9d3b6a8a11"

type memRequests struct {
	mu sync.Mutex
	m  map[string]workspaceroles.Request
}

func (r *memRequests) Create(_ context.Context, q workspaceroles.Request) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, x := range r.m {
		if x.Status == workspaceroles.StatusPending && x.TenantID == q.TenantID && x.Op == q.Op && x.Subject == q.Subject && x.Role == q.Role {
			return workspaceroles.ErrDuplicate
		}
	}
	r.m[q.ID] = q
	return nil
}

func (r *memRequests) Get(_ context.Context, t, id string) (workspaceroles.Request, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	q, ok := r.m[id]
	if !ok || q.TenantID != t {
		return workspaceroles.Request{}, workspaceroles.ErrNoRequest
	}
	return q, nil
}

func (r *memRequests) Pending(_ context.Context, t string, now time.Time) ([]workspaceroles.Request, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []workspaceroles.Request
	for _, q := range r.m {
		if q.TenantID == t && q.Status == workspaceroles.StatusPending && now.Before(q.ExpiresAt) {
			out = append(out, q)
		}
	}
	return out, nil
}

func (r *memRequests) Decide(_ context.Context, t, id, status, by string, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	q, ok := r.m[id]
	if !ok || q.TenantID != t || q.Status != workspaceroles.StatusPending {
		return workspaceroles.ErrNotPending
	}
	q.Status, q.DecidedBy, q.DecidedAt = status, by, &at
	r.m[id] = q
	return nil
}

type settings struct{ fourEyes bool }

func (s *settings) Settings(context.Context, string) (domaintenant.Settings, error) {
	return domaintenant.Settings{TenantID: svcTenant, FourEyesRoles: s.fourEyes}, nil
}

type audit struct{ actions []string }

func (a *audit) Change(_ context.Context, _, _, action string, _, _ any, _ map[string]any) error {
	a.actions = append(a.actions, action)
	return nil
}

type world struct {
	ws               *fakeacs.Workspaces
	svc              *workspaceroles.Service
	set              *settings
	log              *audit
	admin, admin2, p string
}

func newWorld(t *testing.T) *world {
	ws := fakeacs.NewWorkspaces(t)
	w := &world{ws: ws, set: &settings{}, log: &audit{}, admin: uuid.NewString(), admin2: uuid.NewString(), p: uuid.NewString()}
	ws.Administrator(svcTenant, w.admin)
	ws.Administrator(svcTenant, w.admin2)
	ws.Member(svcTenant, w.p)
	w.svc = workspaceroles.NewService(ws.Workspace, &memRequests{m: map[string]workspaceroles.Request{}}, w.set, w.log)
	return w
}

func actor(sub string) access.Principal {
	return access.Principal{Kind: access.KindUser, Subject: sub, TenantID: svcTenant}
}

func user(id string) workspaceroles.Subject { return workspaceroles.Subject{Type: "user", ID: id} }

func (w *world) decide(t *testing.T, sub string, perm workspacerole.Permission) bool {
	t.Helper()
	got, err := w.ws.Workspace.DecideEach(context.Background(), svcTenant, sub, []workspacerole.Permission{perm})
	if err != nil {
		t.Fatal(err)
	}
	return got[0]
}

func code(err error) string {
	var ae *apperrors.AppError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return ""
}

// AT-21 (service part): a grant reaches ACS at once, a removal too; both
// are audited; the overview lists the holding.
func TestGrantAndRevoke(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	res, err := w.svc.Change(ctx, actor(w.admin), workspaceroles.OpGrant, user(w.p), workspacerole.Operator)
	if err != nil || res.Status != "applied" {
		t.Fatalf("grant: %+v %v", res, err)
	}
	if !w.decide(t, w.p, workspacerole.MessagesSend) {
		t.Fatal("granted role not in ACS")
	}
	ov, err := w.svc.List(ctx, svcTenant)
	if err != nil || len(ov.Assignments) != 1 || ov.Assignments[0].Role != workspacerole.Operator || ov.Assignments[0].Subject != user(w.p) || ov.FourEyes {
		t.Fatalf("overview %+v %v", ov, err)
	}
	if _, err := w.svc.Change(ctx, actor(w.admin), workspaceroles.OpRevoke, user(w.p), workspacerole.Operator); err != nil {
		t.Fatal(err)
	}
	if w.decide(t, w.p, workspacerole.MessagesSend) {
		t.Fatal("removed role still allows")
	}
	if len(w.log.actions) != 2 || w.log.actions[0] != "workspace_role.granted" || w.log.actions[1] != "workspace_role.revoked" {
		t.Fatalf("audit %v", w.log.actions)
	}
}

// DEC-20: never one's own roles, only members, only the six roles, people
// not teams for a grant.
func TestRefusals(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	stranger := uuid.NewString()
	cases := []struct {
		name string
		op   workspaceroles.Op
		sub  workspaceroles.Subject
		role workspacerole.Role
		want string
	}{
		{"self grant", workspaceroles.OpGrant, user(w.admin), workspacerole.Admin, "CANNOT_SELF_ASSIGN"},
		{"self revoke", workspaceroles.OpRevoke, user(w.admin), workspacerole.Admin, "CANNOT_SELF_ASSIGN"},
		{"not a member", workspaceroles.OpGrant, user(stranger), workspacerole.Viewer, apperrors.CodeValidation},
		{"unknown role", workspaceroles.OpGrant, user(w.p), "mailos_admin", apperrors.CodeValidation},
		{"team grant", workspaceroles.OpGrant, workspaceroles.Subject{Type: "team", ID: uuid.NewString()}, workspacerole.Viewer, apperrors.CodeValidation},
		{"bad subject", workspaceroles.OpGrant, workspaceroles.Subject{Type: "group", ID: uuid.NewString()}, workspacerole.Viewer, apperrors.CodeValidation},
		{"bad id", workspaceroles.OpGrant, user("bob"), workspacerole.Viewer, apperrors.CodeValidation},
	}
	for _, c := range cases {
		if _, err := w.svc.Change(ctx, actor(w.admin), c.op, c.sub, c.role); code(err) != c.want {
			t.Errorf("%s: %v, want %s", c.name, err, c.want)
		}
	}
	if len(w.log.actions) != 0 {
		t.Fatalf("a refused change was written: %v", w.log.actions)
	}
	if w.decide(t, w.p, workspacerole.Access) {
		t.Fatal("refused grant reached ACS")
	}
}

// Four eyes: the change waits; the requester cannot approve it, nor the
// person it changes; a second administrator applies it once; a rejected
// or applied request is closed.
func TestFourEyes(t *testing.T) {
	w := newWorld(t)
	w.set.fourEyes = true
	ctx := context.Background()
	res, err := w.svc.Change(ctx, actor(w.admin), workspaceroles.OpGrant, user(w.p), workspacerole.Auditor)
	if err != nil || res.Status != workspaceroles.StatusPending || res.Request == nil {
		t.Fatalf("request: %+v %v", res, err)
	}
	if w.decide(t, w.p, workspacerole.AuditRead) {
		t.Fatal("a pending change reached ACS")
	}
	if _, err := w.svc.Change(ctx, actor(w.admin2), workspaceroles.OpGrant, user(w.p), workspacerole.Auditor); code(err) != apperrors.CodeConflict {
		t.Fatalf("duplicate pending: %v", err)
	}
	if _, err := w.svc.Approve(ctx, actor(w.admin), res.Request.ID); code(err) != apperrors.CodeFourEyesRequired {
		t.Fatalf("requester approved: %v", err)
	}
	ov, _ := w.svc.List(ctx, svcTenant)
	if len(ov.Requests) != 1 || !ov.FourEyes {
		t.Fatalf("overview %+v", ov)
	}
	if _, err := w.svc.Approve(ctx, actor(w.admin2), res.Request.ID); err != nil {
		t.Fatal(err)
	}
	if !w.decide(t, w.p, workspacerole.AuditRead) {
		t.Fatal("approved change not in ACS")
	}
	if _, err := w.svc.Approve(ctx, actor(w.admin2), res.Request.ID); code(err) != apperrors.CodeConflict {
		t.Fatalf("approved twice: %v", err)
	}
	// The person a request changes cannot approve it.
	res, _ = w.svc.Change(ctx, actor(w.admin), workspaceroles.OpGrant, user(w.admin2), workspacerole.Viewer)
	if _, err := w.svc.Approve(ctx, actor(w.admin2), res.Request.ID); code(err) != "CANNOT_SELF_ASSIGN" {
		t.Fatalf("subject approved own change: %v", err)
	}
	if r, err := w.svc.Reject(ctx, actor(w.admin), res.Request.ID); err != nil || r.Status != workspaceroles.StatusRejected {
		t.Fatalf("withdraw: %+v %v", r, err)
	}
	if _, err := w.svc.Approve(ctx, actor(w.p), uuid.NewString()); code(err) != apperrors.CodeNotFound {
		t.Fatalf("unknown request: %v", err)
	}
}

// An expired request cannot be approved.
func TestExpiredRequest(t *testing.T) {
	w := newWorld(t)
	w.set.fourEyes = true
	now := time.Now()
	w.svc.WithClock(func() time.Time { return now })
	res, err := w.svc.Change(context.Background(), actor(w.admin), workspaceroles.OpGrant, user(w.p), workspacerole.Viewer)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(workspaceroles.RequestTTL + time.Minute)
	if _, err := w.svc.Approve(context.Background(), actor(w.admin2), res.Request.ID); code(err) != apperrors.CodeConflict {
		t.Fatalf("expired approved: %v", err)
	}
}

// ACS down: 503, nothing written (AT-22).
func TestUnavailable(t *testing.T) {
	w := newWorld(t)
	w.ws.ACS.SetUnavailable(true)
	if _, err := w.svc.Change(context.Background(), actor(w.admin), workspaceroles.OpGrant, user(w.p), workspacerole.Viewer); code(err) != apperrors.CodeUnavailable {
		t.Fatalf("ACS down: %v", err)
	}
	if _, err := w.svc.List(context.Background(), svcTenant); code(err) != apperrors.CodeUnavailable {
		t.Fatalf("list with ACS down: %v", err)
	}
}
