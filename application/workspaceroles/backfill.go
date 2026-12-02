// Package workspaceroles moves the MailOS tenant plane's roles from the
// IAM's mailos_* custom roles into ACS (module v2, mailos/workspace)
// without changing anyone's access (MailOS readiness §1.9, §6.2; plan
// P27). The backfill writes only what is effective today; the
// reconciliation proves ACS equals it, offline (no request-path shadow,
// DEC-24).
//
// Effective today (person P holds role R in workspace T) needs all of:
// R is a mailos_* custom role on tenant T (not on an organization); P
// holds it directly or through a team; P is a member of T; and P is
// assigned to the console application, directly, through a team or
// through an organization (DEC-05: the assignment gate stays, and only
// assigned holders are backfilled). Every holder left out is reported
// with the reason, for the owner's written decision.
package workspaceroles

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
)

// Snapshot is the read-only export from the IAM for one workspace, taken
// while mailos_* grants are frozen (runbook
// mailOS/docs/runbooks/tenant-plane-acs-migration.md).
type Snapshot struct {
	// TenantID is the workspace; ConsoleApplicationID MailOS's Console
	// application, which keys product_enablement:<tenant>_<console>.
	TenantID             string    `json:"tenant_id"`
	ConsoleApplicationID string    `json:"console_application_id"`
	TakenAt              time.Time `json:"taken_at"`
	// Roles are the custom_roles named mailos_% on the tenant or on its
	// organizations.
	Roles []IAMRole `json:"roles"`
	// Grants are the IAM's role-assignment export (GET
	// /api/v1/authorization/role-assignments) for those roles.
	Grants []Grant `json:"grants"`
	// Assignments are today's console application's app_assignments.
	Assignments []Assignment `json:"assignments"`
	// Members are the tenant's active members; TeamMembers and OrgMembers
	// the active team and organization memberships.
	Members     []Member     `json:"members"`
	TeamMembers []TeamMember `json:"team_members"`
	OrgMembers  []OrgMember  `json:"org_members"`
}

// IAMRole is a custom_roles row.
type IAMRole struct {
	RoleID       string `json:"role_id"`
	Name         string `json:"name"`
	ResourceType string `json:"resource_type"` // tenant | organization
	ResourceID   string `json:"resource_id"`
}

// Grant is one IAM role assignment (the IAM's JSON shape).
type Grant struct {
	GrantID      string `json:"grant_id"`
	RoleID       string `json:"role_id"`
	ResourceType string `json:"resource_type"`
	ResourceID   string `json:"resource_id"`
	UserUUID     string `json:"user_uuid,omitempty"`
	TeamUUID     string `json:"team_uuid,omitempty"`
}

// Assignment is one app_assignments row: exactly one subject.
type Assignment struct {
	UserUUID         string     `json:"user_uuid,omitempty"`
	TeamUUID         string     `json:"team_uuid,omitempty"`
	OrganizationUUID string     `json:"organization_uuid,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
}

// Member is a tenant member; Role (owner, admin or member) is optional
// and, when set, lets the reconciliation check manage_roles too.
type Member struct {
	UserUUID string `json:"user_uuid"`
	Role     string `json:"role,omitempty"`
}

// TeamMember and OrgMember are active memberships.
type TeamMember struct {
	TeamUUID string `json:"team_uuid"`
	UserUUID string `json:"user_uuid"`
}

type OrgMember struct {
	OrganizationUUID string `json:"organization_uuid"`
	UserUUID         string `json:"user_uuid"`
}

// Row kinds. Only missing_in_acs, extra_in_acs and the check_* kinds fail
// a reconciliation; excluded_* rows need the owner's written decision;
// team_expanded and unknown_role are notes.
const (
	KindMissing            = "missing_in_acs"
	KindExtra              = "extra_in_acs"
	KindCheckMissing       = "check_missing"
	KindCheckExtra         = "check_extra"
	KindExcludedOrgScoped  = "excluded_org_scoped"
	KindExcludedUnassigned = "excluded_unassigned"
	KindExcludedNotMember  = "excluded_not_member"
	KindTeamExpanded       = "team_expanded"
	KindUnknownRole        = "unknown_role"
)

// Row is one line of a plan or reconciliation report (CSV: kind, role or
// permission, user, detail).
type Row struct {
	Kind, Name, UserUUID, Detail string
}

// Plan is what the backfill writes for a snapshot, and who holds which
// role today.
type Plan struct {
	TenantID string
	Product  string
	// SnapshotAt is the snapshot's time; it keys the writes.
	SnapshotAt time.Time
	// Writes are the role tuples, users and teams, sorted.
	Writes []acs.RoleHolding
	// Today is the effective holders: role → users.
	Today map[workspacerole.Role]map[string]bool
	// Rows are the excluded holders and the notes, sorted.
	Rows []Row
}

func validUUID(s string) bool { _, err := uuid.Parse(s); return err == nil && len(s) == 36 }

// Validate checks the snapshot's shape: one tenant, UUIDs everywhere,
// grants and roles of that tenant or its organizations.
func (s Snapshot) Validate() error {
	if !validUUID(s.TenantID) || !validUUID(s.ConsoleApplicationID) {
		return errors.New("snapshot: tenant_id and console_application_id must be UUIDs")
	}
	if s.TakenAt.IsZero() {
		return errors.New("snapshot: taken_at is required")
	}
	for _, r := range s.Roles {
		switch {
		case !validUUID(r.RoleID):
			return fmt.Errorf("snapshot: role %q: role_id is not a UUID", r.Name)
		case r.ResourceType == "tenant" && r.ResourceID != s.TenantID:
			return fmt.Errorf("snapshot: role %s is on another tenant", r.RoleID)
		case r.ResourceType != "tenant" && r.ResourceType != "organization":
			return fmt.Errorf("snapshot: role %s: resource_type %q", r.RoleID, r.ResourceType)
		case !strings.HasPrefix(r.Name, "mailos_"):
			return fmt.Errorf("snapshot: role %s (%q) is not a mailos_ role", r.RoleID, r.Name)
		}
	}
	for _, g := range s.Grants {
		if (g.UserUUID == "") == (g.TeamUUID == "") {
			return fmt.Errorf("snapshot: grant %s names neither or both of a user and a team", g.GrantID)
		}
		if !validUUID(g.UserUUID+g.TeamUUID) || !validUUID(g.RoleID) {
			return fmt.Errorf("snapshot: grant %s: IDs must be UUIDs", g.GrantID)
		}
		if g.ResourceType == "tenant" && g.ResourceID != s.TenantID {
			return fmt.Errorf("snapshot: grant %s is on another tenant", g.GrantID)
		}
	}
	for _, a := range s.Assignments {
		if n := len(slices.DeleteFunc([]string{a.UserUUID, a.TeamUUID, a.OrganizationUUID}, func(x string) bool { return x == "" })); n != 1 {
			return errors.New("snapshot: an assignment names exactly one of a user, a team and an organization")
		}
	}
	for _, m := range s.Members {
		if !validUUID(m.UserUUID) {
			return errors.New("snapshot: member user_uuid must be a UUID")
		}
	}
	for _, m := range s.TeamMembers {
		if !validUUID(m.UserUUID) || !validUUID(m.TeamUUID) {
			return errors.New("snapshot: team member IDs must be UUIDs")
		}
	}
	return nil
}

// index is the snapshot's memberships and assignments.
type index struct {
	members     map[string]string          // user → tenant role ("" member when unknown)
	teamMembers map[string][]string        // team → users
	userTeams   map[string]map[string]bool // user → teams
	userOrgs    map[string]map[string]bool // user → organizations
	assignments []Assignment
	at          time.Time
}

func newIndex(s Snapshot) index {
	ix := index{members: map[string]string{}, teamMembers: map[string][]string{}, userTeams: map[string]map[string]bool{},
		userOrgs: map[string]map[string]bool{}, at: s.TakenAt}
	for _, m := range s.Members {
		ix.members[m.UserUUID] = m.Role
	}
	for _, m := range s.TeamMembers {
		ix.teamMembers[m.TeamUUID] = append(ix.teamMembers[m.TeamUUID], m.UserUUID)
		if ix.userTeams[m.UserUUID] == nil {
			ix.userTeams[m.UserUUID] = map[string]bool{}
		}
		ix.userTeams[m.UserUUID][m.TeamUUID] = true
	}
	for _, m := range s.OrgMembers {
		if ix.userOrgs[m.UserUUID] == nil {
			ix.userOrgs[m.UserUUID] = map[string]bool{}
		}
		ix.userOrgs[m.UserUUID][m.OrganizationUUID] = true
	}
	for _, a := range s.Assignments {
		if a.ExpiresAt == nil || a.ExpiresAt.After(s.TakenAt) {
			ix.assignments = append(ix.assignments, a)
		}
	}
	for t := range ix.teamMembers {
		sort.Strings(ix.teamMembers[t])
	}
	return ix
}

func (ix index) member(user string) bool { _, ok := ix.members[user]; return ok }

// assigned is the IAM's assignment rule (app_access_repository assignedTo):
// direct, through a team or through an organization.
func (ix index) assigned(user string) bool {
	for _, a := range ix.assignments {
		if a.UserUUID == user || ix.userTeams[user][a.TeamUUID] || ix.userOrgs[user][a.OrganizationUUID] {
			return true
		}
	}
	return false
}

// NewPlan computes the backfill for a snapshot.
func NewPlan(s Snapshot) (Plan, error) {
	if err := s.Validate(); err != nil {
		return Plan{}, err
	}
	ix := newIndex(s)
	p := Plan{TenantID: s.TenantID, Product: s.ConsoleApplicationID, SnapshotAt: s.TakenAt.UTC(), Today: map[workspacerole.Role]map[string]bool{}}
	type roleInfo struct {
		role      workspacerole.Role
		orgScoped bool
	}
	roles := map[string]roleInfo{}
	for _, r := range s.Roles {
		role, ok := workspacerole.FromIAMRole(r.Name)
		if !ok {
			p.Rows = append(p.Rows, Row{Kind: KindUnknownRole, Name: r.Name, Detail: "role " + r.RoleID + " is not one of the six MailOS roles; not migrated"})
			continue
		}
		roles[r.RoleID] = roleInfo{role: role, orgScoped: r.ResourceType == "organization"}
	}
	writes := map[acs.RoleHolding]bool{}
	hold := func(role workspacerole.Role, user string) {
		if p.Today[role] == nil {
			p.Today[role] = map[string]bool{}
		}
		p.Today[role][user] = true
	}
	for _, g := range s.Grants {
		ri, ok := roles[g.RoleID]
		if !ok {
			continue // another role's grant
		}
		people, via := []string{g.UserUUID}, "direct grant"
		if g.TeamUUID != "" {
			people, via = ix.teamMembers[g.TeamUUID], "team "+g.TeamUUID
		}
		if ri.orgScoped {
			for _, u := range people {
				p.Rows = append(p.Rows, Row{Kind: KindExcludedOrgScoped, Name: string(ri.role), UserUUID: u, Detail: via + "; role on organization " + g.ResourceID})
			}
			continue
		}
		var eligible, unassigned []string
		for _, u := range people {
			switch {
			case !ix.member(u):
				p.Rows = append(p.Rows, Row{Kind: KindExcludedNotMember, Name: string(ri.role), UserUUID: u, Detail: via})
			case !ix.assigned(u):
				unassigned = append(unassigned, u)
				p.Rows = append(p.Rows, Row{Kind: KindExcludedUnassigned, Name: string(ri.role), UserUUID: u, Detail: via})
			default:
				eligible = append(eligible, u)
			}
		}
		for _, u := range eligible {
			hold(ri.role, u)
		}
		switch {
		case g.TeamUUID == "":
			if len(eligible) == 1 {
				writes[acs.RoleHolding{Role: ri.role, Subject: acs.User(eligible[0])}] = true
			}
		case len(unassigned) == 0:
			writes[acs.RoleHolding{Role: ri.role, Subject: acs.TeamMembers(g.TeamUUID)}] = true
		default:
			// A team tuple would reach its unassigned members: write the
			// assigned members one by one instead.
			for _, u := range eligible {
				writes[acs.RoleHolding{Role: ri.role, Subject: acs.User(u)}] = true
			}
			p.Rows = append(p.Rows, Row{Kind: KindTeamExpanded, Name: string(ri.role), Detail: fmt.Sprintf("team %s: %d assigned members written as users, %d unassigned left out", g.TeamUUID, len(eligible), len(unassigned))})
		}
	}
	for h := range writes {
		p.Writes = append(p.Writes, h)
	}
	sort.Slice(p.Writes, func(i, j int) bool { return holdingKey(p.Writes[i]) < holdingKey(p.Writes[j]) })
	sortRows(p.Rows)
	return p, nil
}

func holdingKey(h acs.RoleHolding) string {
	s := string(h.Role) + "@" + h.Subject.Type + ":" + h.Subject.ID
	if h.Subject.Relation != "" {
		s += "#" + h.Subject.Relation
	}
	return s
}

func sortRows(rows []Row) {
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.UserUUID != b.UserUUID {
			return a.UserUUID < b.UserUUID
		}
		return a.Detail < b.Detail
	})
}

// Batch is one ACS write of the backfill, recorded for its undo.
type Batch struct {
	IdempotencyKey string   `json:"idempotency_key"`
	Tuples         []string `json:"tuples"` // role@type:id[#member]
	ZedToken       string   `json:"zedtoken"`
}

// Manifest is the backfill's record: the batches written and the newest
// ZedToken, which the reconciliation reads at.
type Manifest struct {
	TenantID  string    `json:"tenant_id"`
	Product   string    `json:"console_application_id"`
	WrittenAt time.Time `json:"written_at"`
	Batches   []Batch   `json:"batches"`
	ZedToken  string    `json:"zedtoken"`
}

// Backfill writes a plan through the workspace client.
type Backfill struct {
	Workspace *acs.Workspace
	Now       func() time.Time
	Retry     Retry
}

// Retry is how the offline tools ride out ACS being briefly unavailable,
// over its quota (QUOTA_EXCEEDED answers ResourceExhausted, which the
// client reports as unavailable) or between replicas: Attempts tries
// (default 6), waiting Wait (default 1 s), then twice as long each time,
// at most 30 s. A refusal (an error with ACS's reason) and "not enabled"
// are never retried. Writes are safe to retry: each batch has its
// idempotency key, and a touch or delete is idempotent anyway.
type Retry struct {
	Attempts int
	Wait     time.Duration
}

func (r Retry) do(ctx context.Context, fn func() error) error {
	attempts, wait := r.Attempts, r.Wait
	if attempts <= 0 {
		attempts = 6
	}
	if wait <= 0 {
		wait = time.Second
	}
	var err error
	for i := range attempts {
		if err = fn(); err == nil || !errors.Is(err, acs.ErrUnavailable) || acs.Reason(err) != "" || i == attempts-1 {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
		wait = min(2*wait, 30*time.Second)
	}
	return err
}

// batchKey is the idempotency key of a batch: a retry of the same
// snapshot's batch replays (ACS answers the first write within 24 h); a
// new snapshot writes again, so a rerun on a fresh snapshot repairs a
// tuple lost since.
func batchKey(tenant string, at time.Time, tuples []string) string {
	sum := sha256.Sum256([]byte(tenant + "\n" + at.Format(time.RFC3339Nano) + "\n" + strings.Join(tuples, "\n")))
	return "mailos-ws-backfill-" + hex.EncodeToString(sum[:16])
}

// Run writes the workspace's structure and the plan's tuples, at most
// acs.MaxUpdates per write, each with its idempotency key.
func (b Backfill) Run(ctx context.Context, p Plan) (Manifest, error) {
	now := time.Now
	if b.Now != nil {
		now = b.Now
	}
	m := Manifest{TenantID: p.TenantID, Product: p.Product, WrittenAt: now().UTC()}
	if b.Workspace == nil || b.Workspace.Product != p.Product {
		return m, errors.New("backfill: the workspace client's product is not the snapshot's console application")
	}
	if err := b.Retry.do(ctx, func() error { return b.Workspace.Ensure(ctx, p.TenantID) }); err != nil {
		return m, fmt.Errorf("backfill: workspace structure: %w", err)
	}
	for start := 0; start < len(p.Writes); start += acs.MaxUpdates {
		chunk := p.Writes[start:min(start+acs.MaxUpdates, len(p.Writes))]
		tuples := make([]string, len(chunk))
		for i, h := range chunk {
			tuples[i] = holdingKey(h)
		}
		key := batchKey(p.TenantID, p.SnapshotAt, tuples)
		var tok string
		err := b.Retry.do(ctx, func() (err error) {
			tok, err = b.Workspace.WriteRoles(ctx, p.TenantID, chunk, nil, key)
			return err
		})
		if err != nil {
			return m, fmt.Errorf("backfill: batch %d: %w", len(m.Batches)+1, err)
		}
		m.Batches = append(m.Batches, Batch{IdempotencyKey: key, Tuples: tuples, ZedToken: tok})
		m.ZedToken = tok
	}
	return m, nil
}

// ParseTuple reads a manifest tuple back.
func ParseTuple(s string) (acs.RoleHolding, error) {
	r, sub, ok := strings.Cut(s, "@")
	role, okRole := workspacerole.Parse(r)
	typ, rest, okSub := strings.Cut(sub, ":")
	id, rel, _ := strings.Cut(rest, "#")
	if !ok || !okRole || !okSub || !validUUID(id) {
		return acs.RoleHolding{}, fmt.Errorf("manifest tuple %q", s)
	}
	switch {
	case typ == workspacerole.UserType && rel == "":
	case typ == workspacerole.TeamType && rel == workspacerole.TeamMemberRole:
	default:
		return acs.RoleHolding{}, fmt.Errorf("manifest tuple %q", s)
	}
	return acs.RoleHolding{Role: role, Subject: acs.Subject{Type: typ, ID: id, Relation: rel}}, nil
}

// Undo deletes the tuples a manifest recorded (the rollback). The
// workspace's structure stays: it grants nothing alone. ACS refuses to
// delete a tuple whose subject has left the tenant (SUBJECT_NOT_IN_TENANT);
// such a batch is deleted tuple by tuple and the refused tuples are
// returned in left: they grant nothing (every role permission needs the
// membership), and go to the owner with the rollback record.
func (b Backfill) Undo(ctx context.Context, m Manifest) (tok string, left []string, err error) {
	write := func(del []acs.RoleHolding, key string) error {
		return b.Retry.do(ctx, func() (err error) {
			var t string
			if t, err = b.Workspace.WriteRoles(ctx, m.TenantID, nil, del, key); err == nil {
				tok = t
			}
			return err
		})
	}
	for i, batch := range m.Batches {
		var del []acs.RoleHolding
		for _, t := range batch.Tuples {
			h, err := ParseTuple(t)
			if err != nil {
				return tok, left, err
			}
			del = append(del, h)
		}
		if len(del) == 0 {
			continue
		}
		key := "undo-" + batch.IdempotencyKey
		err := write(del, key)
		if errors.Is(err, acs.ErrSubjectNotInTenant) {
			err = nil
			for j, h := range del {
				switch e := write([]acs.RoleHolding{h}, fmt.Sprintf("%s-%d", key, j)); {
				case errors.Is(e, acs.ErrSubjectNotInTenant):
					left = append(left, batch.Tuples[j])
				case e != nil:
					err = e
				}
				if err != nil {
					break
				}
			}
		}
		if err != nil {
			return tok, left, fmt.Errorf("undo: batch %d: %w", i+1, err)
		}
	}
	return tok, left, nil
}
