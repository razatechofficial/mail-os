package acs

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/razatechofficial/mail-os/domain/workspacerole"
)

// Workspace is MailOS's module in ACS's tenant scopes, the tenant plane
// (module v2): mailos/workspace:<tenant>, always written and checked in
// that tenant's scope. Errors are this package's, for the guard to map
// (MailOS readiness §6.3):
//
//   - ErrNotEnabled (404): MailOS is not enabled for the workspace, or not
//     bound there (also ErrNotBound: alert, the IAM's enablement binds);
//   - ErrSubjectNotInTenant (404): the person is not in the workspace;
//   - ErrUnavailable (503): ACS did not answer, or refused MailOS's own
//     request (Reason says why: alert). Never an allow.
//
// With Tokens set, every write remembers ACS's ZedToken for the workspace
// and every check and read in it is answered at least as fresh, so a role
// granted or removed through MailOS takes effect on the next request on
// every replica. The key is the workspace, not the person, because a team
// grant reaches many people.
type Workspace struct {
	Client *Client
	// Product is MailOS's Console application UUID, which keys the IAM's
	// product_enablement:<tenant>_<Product>.
	Product string
	Tokens  Freshness
	// EnsureTTL is how long a workspace's structure is taken as written
	// (default 5 min); after it, a "not enabled" writes it again first.
	EnsureTTL time.Duration
	// Now is the clock (tests).
	Now func() time.Time

	mu      sync.Mutex
	ensured map[string]time.Time
}

// ErrNotEnabled means MailOS is not enabled for the workspace.
var ErrNotEnabled = errors.New("mailos is not enabled for this workspace")

// RoleHolding is one role tuple: a user, or a team's members.
type RoleHolding struct {
	Role    workspacerole.Role
	Subject Subject
}

func (w *Workspace) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func object(tenant string) Object { return Object{Type: workspacerole.ObjectType, ID: tenant} }

func tokenKey(tenant string) string { return "workspace:" + tenant }

// classify maps a client error to the tenant plane's errors.
func classify(err error) error {
	switch {
	case err == nil, errors.Is(err, ErrUnavailable), errors.Is(err, ErrSubjectNotInTenant):
		return err
	case errors.Is(err, ErrNotBound):
		return fmt.Errorf("%w: %w", ErrNotEnabled, err)
	case Reason(err) != "":
		return fmt.Errorf("%w: ACS refused a tenant-plane call: %w", ErrUnavailable, err)
	}
	return err
}

// Refusal reasons of the tenant plane, for logs and metrics (RefusalOf).
const (
	RefusalNotBound       = "not_bound"        // no ACS binding: tenant.bind not approved (404)
	RefusalNotEnabled     = "not_enabled"      // bound, MailOS not enabled there (404)
	RefusalNotInWorkspace = "not_in_workspace" // the person is not in the workspace (404)
	RefusalRefused        = "refused"          // ACS refused MailOS's own request (503)
	RefusalUnavailable    = "unavailable"      // ACS did not answer, or answered badly (503)
)

// RefusalOf names a tenant-plane error by its refusal reason. The first
// three are expected states; the last two are failures worth an alert.
func RefusalOf(err error) string {
	switch {
	case errors.Is(err, ErrNotBound):
		return RefusalNotBound
	case errors.Is(err, ErrNotEnabled):
		// Before the person: Ensure reads the enablement missing from the
		// tenant as not enabled.
		return RefusalNotEnabled
	case errors.Is(err, ErrSubjectNotInTenant):
		return RefusalNotInWorkspace
	case Reason(err) != "":
		return RefusalRefused
	}
	return RefusalUnavailable
}

func (w *Workspace) fresh(ctx context.Context, tenant string) (context.Context, error) {
	if w.Tokens == nil {
		return ctx, nil
	}
	tok, err := w.Tokens.Token(ctx, tokenKey(tenant))
	if err != nil {
		return nil, fmt.Errorf("%w: zedtoken store: %v", ErrUnavailable, err)
	}
	return AtLeastAsFresh(ctx, tok), nil
}

func (w *Workspace) remember(ctx context.Context, tenant, tok string) error {
	if w.Tokens == nil || tok == "" {
		return nil
	}
	if err := w.Tokens.Remember(ctx, tokenKey(tenant), tok); err != nil {
		// The write stands (and is idempotent): failing makes the caller
		// retry before anyone relies on the change.
		return fmt.Errorf("%w: zedtoken store: %v", ErrUnavailable, err)
	}
	return nil
}

func valid(tenant, subject string) error {
	if tenant == "" || tenant == PlatformTenant || subject == "" {
		return errors.New("acs: a tenant plane call needs a tenant and a subject")
	}
	return nil
}

// Decide answers whether subject has perm in the workspace, in one
// CheckBulk with whether MailOS is enabled there. A workspace MailOS has
// not seen yet has its structure written first (Ensure), once.
func (w *Workspace) Decide(ctx context.Context, tenant, subject string, perm workspacerole.Permission) (bool, error) {
	if err := valid(tenant, subject); err != nil {
		return false, err
	}
	got, err := w.check(ctx, tenant, subject, []workspacerole.Permission{perm})
	if err != nil {
		return false, err
	}
	return got[0], nil
}

// DecideEach answers, in one CheckBulk with whether MailOS is enabled
// there, whether subject has each of perms in the workspace (the guard
// asks access and the route's permissions together).
func (w *Workspace) DecideEach(ctx context.Context, tenant, subject string, perms []workspacerole.Permission) ([]bool, error) {
	if err := valid(tenant, subject); err != nil {
		return nil, err
	}
	if len(perms) == 0 {
		return nil, errors.New("acs: no permission to decide")
	}
	return w.check(ctx, tenant, subject, perms)
}

// Capabilities lists the role permissions subject holds in the workspace,
// and ManageRoles when they hold it, in workspacerole's order.
func (w *Workspace) Capabilities(ctx context.Context, tenant, subject string) ([]workspacerole.Permission, error) {
	if err := valid(tenant, subject); err != nil {
		return nil, err
	}
	perms := append(workspacerole.AllPermissions(), workspacerole.ManageRoles)
	got, err := w.check(ctx, tenant, subject, perms)
	if err != nil {
		return nil, err
	}
	var out []workspacerole.Permission
	for i, ok := range got {
		if ok {
			out = append(out, perms[i])
		}
	}
	return out, nil
}

// check asks enabled and perms together; not enabled is ErrNotEnabled,
// after writing the structure once if it may be missing.
func (w *Workspace) check(ctx context.Context, tenant, subject string, perms []workspacerole.Permission) ([]bool, error) {
	names := make([]string, 0, len(perms)+1)
	names = append(names, string(workspacerole.Enabled))
	for _, p := range perms {
		names = append(names, string(p))
	}
	for attempt := 0; ; attempt++ {
		cctx, err := w.fresh(ctx, tenant)
		if err != nil {
			return nil, err
		}
		got, err := w.Client.CheckEach(cctx, tenant, object(tenant), names, User(subject))
		if err != nil {
			return nil, classify(err)
		}
		if got[0] {
			return got[1:], nil
		}
		if attempt > 0 || w.isEnsured(tenant) {
			return nil, ErrNotEnabled
		}
		if err := w.Ensure(ctx, tenant); err != nil {
			return nil, err
		}
	}
}

func (w *Workspace) isEnsured(tenant string) bool {
	ttl := w.EnsureTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	at, ok := w.ensured[tenant]
	return ok && w.now().Sub(at) < ttl
}

// Ensure writes the workspace's structure, idempotently:
// mailos/workspace:<tenant>#tenant@tenant:<tenant> and
// #enablement@product_enablement:<tenant>_<Product>. ACS refuses the
// enablement subject unless the IAM's enablement exists in the tenant, so
// a workspace MailOS is not enabled for answers ErrNotEnabled.
func (w *Workspace) Ensure(ctx context.Context, tenant string) error {
	if w.Product == "" {
		return errors.New("acs: Workspace.Product (MailOS's Console application) is not set")
	}
	if err := valid(tenant, "-"); err != nil {
		return err
	}
	ws := object(tenant)
	tok, err := w.Client.Write(ctx, tenant, []Update{
		Touch(ws, workspacerole.TenantRelation, Subject{Type: workspacerole.TenantType, ID: tenant}, time.Time{}),
		Touch(ws, workspacerole.EnablementRelation, Subject{Type: workspacerole.EnablementType, ID: workspacerole.EnablementID(tenant, w.Product)}, time.Time{}),
	}, "")
	if errors.Is(err, ErrSubjectNotInTenant) {
		return fmt.Errorf("%w: %w", ErrNotEnabled, err)
	}
	if err != nil {
		return classify(err)
	}
	if err := w.remember(ctx, tenant, tok); err != nil {
		return err
	}
	w.mu.Lock()
	if w.ensured == nil {
		w.ensured = map[string]time.Time{}
	}
	w.ensured[tenant] = w.now()
	w.mu.Unlock()
	return nil
}

// Holdings lists the workspace's role tuples (users and teams).
func (w *Workspace) Holdings(ctx context.Context, tenant string) ([]RoleHolding, error) {
	if err := valid(tenant, "-"); err != nil {
		return nil, err
	}
	ctx, err := w.fresh(ctx, tenant)
	if err != nil {
		return nil, err
	}
	rels, err := w.Client.Read(ctx, tenant, Filter{ResourceType: workspacerole.ObjectType, ResourceID: tenant})
	if err != nil {
		return nil, classify(err)
	}
	var out []RoleHolding
	for _, r := range rels {
		if role, ok := workspacerole.Parse(r.Relation); ok {
			out = append(out, RoleHolding{Role: role, Subject: r.Subject})
		}
	}
	return out, nil
}

// MaxUpdates is the most role changes one WriteRoles call takes (ACS's
// limit per write).
const MaxUpdates = 100

// WriteRoles grants (touch) or removes (delete) role tuples on the
// workspace in one atomic ACS write and returns its ZedToken.
// idempotencyKey makes a retry within 24 h answer the first write.
func (w *Workspace) WriteRoles(ctx context.Context, tenant string, grants, removals []RoleHolding, idempotencyKey string) (string, error) {
	if err := valid(tenant, "-"); err != nil {
		return "", err
	}
	if n := len(grants) + len(removals); n == 0 || n > MaxUpdates {
		return "", fmt.Errorf("acs: %d role changes in one write (1 to %d)", n, MaxUpdates)
	}
	ws := object(tenant)
	var updates []Update
	for _, h := range grants {
		updates = append(updates, Touch(ws, h.Role.Relation(), h.Subject, time.Time{}))
	}
	for _, h := range removals {
		updates = append(updates, Delete(ws, h.Role.Relation(), h.Subject))
	}
	tok, err := w.Client.Write(ctx, tenant, updates, idempotencyKey)
	if err != nil {
		return "", classify(err)
	}
	return tok, w.remember(ctx, tenant, tok)
}
