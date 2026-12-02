package workspaceroles

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/razatechofficial/mail-os/domain/access"
	domaintenant "github.com/razatechofficial/mail-os/domain/tenant"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
	apperrors "github.com/razatechofficial/mail-os/pkg/errors"
)

// The role-assignment API's use case (IAM ADR 0001 2b, MP7, DEC-20): who
// holds which MailOS role in a workspace, written in ACS
// (mailos/workspace:<tenant>) once the tenant plane decides there. The
// routes are guarded by manage_roles (= tenant->manage_products: the
// workspace's owners and administrators) and the tenant-sensitive class
// (a second factor within 5 minutes); this service adds the IAM's own
// rules for role assignment (iam/server application/customrole
// AssignRole and UnassignGrant): nobody changes their own roles, the
// person must be a member of the workspace, and a workspace that requires
// four eyes needs a second administrator to approve the change.

// Op is a change to a role holding.
type Op string

// Ops.
const (
	OpGrant  Op = "grant"
	OpRevoke Op = "revoke"
)

// Request statuses.
const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusRejected = "rejected"
)

// RequestTTL is how long a four-eyes request waits for its approver.
const RequestTTL = 24 * time.Hour

// Subject is who holds a role: a user, or a team's members.
type Subject struct {
	Type string `json:"type"` // user or team
	ID   string `json:"id"`
}

// RoleAssignment is one role tuple.
type RoleAssignment struct {
	Subject Subject            `json:"subject"`
	Role    workspacerole.Role `json:"role"`
}

// Request is a change waiting for a second administrator.
type Request struct {
	ID          string             `json:"id"`
	TenantID    string             `json:"-"`
	Op          Op                 `json:"op"`
	Subject     Subject            `json:"subject"`
	Role        workspacerole.Role `json:"role"`
	RequestedBy string             `json:"requested_by"`
	RequestedAt time.Time          `json:"requested_at"`
	ExpiresAt   time.Time          `json:"expires_at"`
	Status      string             `json:"status"`
	DecidedBy   string             `json:"decided_by,omitempty"`
	DecidedAt   *time.Time         `json:"decided_at,omitempty"`
}

// Overview is the workspace's holdings, its pending requests and whether
// changes need four eyes.
type Overview struct {
	Assignments []RoleAssignment `json:"assignments"`
	Requests    []Request    `json:"requests"`
	FourEyes    bool         `json:"four_eyes"`
}

// Result is a change's outcome: applied in ACS, pending a second
// administrator, or rejected.
type Result struct {
	Status  string   `json:"status"`
	Request *Request `json:"request,omitempty"`
}

// Store is MailOS's tenant plane in ACS (acs.Workspace).
type Store interface {
	Holdings(ctx context.Context, tenant string) ([]acs.RoleHolding, error)
	WriteRoles(ctx context.Context, tenant string, grants, removals []acs.RoleHolding, idempotencyKey string) (string, error)
	DecideEach(ctx context.Context, tenant, subject string, perms []workspacerole.Permission) ([]bool, error)
}

// Requests stores four-eyes requests.
type Requests interface {
	// Create stores a pending request; ErrDuplicate when the same change
	// is already pending.
	Create(ctx context.Context, r Request) error
	Get(ctx context.Context, tenant, id string) (Request, error)
	Pending(ctx context.Context, tenant string, now time.Time) ([]Request, error)
	// Decide closes a pending request; ErrNotPending when it is not.
	Decide(ctx context.Context, tenant, id, status, by string, at time.Time) error
}

// Settings reads the workspace's four-eyes setting.
type Settings interface {
	Settings(ctx context.Context, tenant string) (domaintenant.Settings, error)
}

// Auditor records every change and refusal in the tenant's audit log.
type Auditor interface {
	Change(ctx context.Context, resourceType, resourceID, action string, before, after any, extra map[string]any) error
}

// Repository errors.
var (
	ErrDuplicate  = errors.New("the same change is already waiting for approval")
	ErrNotPending = errors.New("the request is no longer pending")
	ErrNoRequest  = errors.New("no such request")
)

// Service is the use case.
type Service struct {
	store    Store
	requests Requests
	settings Settings
	audit    Auditor
	now      func() time.Time
}

// NewService builds the service.
func NewService(store Store, requests Requests, settings Settings, audit Auditor) *Service {
	return &Service{store: store, requests: requests, settings: settings, audit: audit, now: time.Now}
}

// WithClock sets the clock (tests).
func (s *Service) WithClock(now func() time.Time) *Service {
	s.now = now
	return s
}

// acsError maps the tenant plane's errors onto the API's.
func acsError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, acs.ErrSubjectNotInTenant):
		return apperrors.Invalid("subject.id", "not_a_member", "the person or team is not a member of this workspace")
	case errors.Is(err, acs.ErrNotEnabled):
		return apperrors.NotFound("not found")
	case errors.Is(err, acs.ErrUnavailable):
		e := apperrors.Unavailable("the authorization service is unavailable; try again shortly")
		e.RetryAfterSeconds = 5
		return e
	}
	return err
}

func holding(sub Subject, role workspacerole.Role) acs.RoleHolding {
	if sub.Type == workspacerole.TeamType {
		return acs.RoleHolding{Role: role, Subject: acs.TeamMembers(sub.ID)}
	}
	return acs.RoleHolding{Role: role, Subject: acs.User(sub.ID)}
}

// List is the workspace's role holdings and pending requests.
func (s *Service) List(ctx context.Context, tenant string) (Overview, error) {
	hs, err := s.store.Holdings(ctx, tenant)
	if err != nil {
		return Overview{}, acsError(err)
	}
	out := Overview{Assignments: []RoleAssignment{}, Requests: []Request{}}
	for _, h := range hs {
		out.Assignments = append(out.Assignments, RoleAssignment{Subject: Subject{Type: h.Subject.Type, ID: h.Subject.ID}, Role: h.Role})
	}
	slices.SortFunc(out.Assignments, func(a, b RoleAssignment) int {
		if c := compare(a.Subject.Type+a.Subject.ID, b.Subject.Type+b.Subject.ID); c != 0 {
			return c
		}
		return compare(string(a.Role), string(b.Role))
	})
	reqs, err := s.requests.Pending(ctx, tenant, s.now())
	if err != nil {
		return Overview{}, err
	}
	out.Requests = append(out.Requests, reqs...)
	set, err := s.settings.Settings(ctx, tenant)
	if err != nil {
		return Overview{}, err
	}
	out.FourEyes = set.FourEyesRoles
	return out, nil
}

func compare(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// validate applies the API's rules to a change by actor.
func (s *Service) validate(ctx context.Context, actor access.Principal, op Op, sub Subject, role workspacerole.Role) error {
	if _, ok := workspacerole.Parse(string(role)); !ok {
		return apperrors.Invalid("role", "unknown_role", "role is one of admin, template_editor, template_publisher, operator, auditor, viewer")
	}
	if uuid.Validate(sub.ID) != nil {
		return apperrors.Invalid("subject.id", "invalid", "subject.id is an IAM user or team UUID")
	}
	switch sub.Type {
	case workspacerole.UserType:
	case workspacerole.TeamType:
		// A team may hold the person assigning; MailOS cannot see team
		// membership, so it cannot refuse a self-assignment through one.
		if op == OpGrant {
			return apperrors.Invalid("subject.type", "team_grant_not_supported", "roles are granted to people; a team's existing role can be removed")
		}
	default:
		return apperrors.Invalid("subject.type", "invalid", "subject.type is user or team")
	}
	if sub.Type == workspacerole.UserType && sub.ID == actor.Subject {
		return apperrors.NewAppError(apperrors.KindForbidden, "CANNOT_SELF_ASSIGN", "you cannot change your own MailOS roles")
	}
	if sub.Type == workspacerole.UserType && op == OpGrant {
		// The person must be a member of the workspace (ACS refuses
		// anyone else: SUBJECT_NOT_IN_TENANT).
		if _, err := s.store.DecideEach(ctx, actor.TenantID, sub.ID, []workspacerole.Permission{workspacerole.InWorkspace}); err != nil {
			return acsError(err)
		}
	}
	return nil
}

// Change grants or removes role for sub, as actor (who holds manage_roles
// and signed in recently: the route's guard). With four eyes it is stored
// as a request for a second administrator instead.
func (s *Service) Change(ctx context.Context, actor access.Principal, op Op, sub Subject, role workspacerole.Role) (Result, error) {
	tenant := actor.TenantID
	if err := s.validate(ctx, actor, op, sub, role); err != nil {
		return Result{}, err
	}
	set, err := s.settings.Settings(ctx, tenant)
	if err != nil {
		return Result{}, err
	}
	if set.FourEyesRoles {
		now := s.now().UTC()
		r := Request{ID: uuid.NewString(), TenantID: tenant, Op: op, Subject: sub, Role: role, RequestedBy: actor.Subject,
			RequestedAt: now, ExpiresAt: now.Add(RequestTTL), Status: StatusPending}
		if err := s.requests.Create(ctx, r); err != nil {
			if errors.Is(err, ErrDuplicate) {
				return Result{}, apperrors.Conflict(err.Error())
			}
			return Result{}, err
		}
		if err := s.audit.Change(ctx, "workspace_role", sub.Type+":"+sub.ID, "workspace_role.requested", nil, r, nil); err != nil {
			return Result{}, err
		}
		return Result{Status: StatusPending, Request: &r}, nil
	}
	if err := s.apply(ctx, tenant, op, sub, role, uuid.NewString(), actor.Subject, ""); err != nil {
		return Result{}, err
	}
	return Result{Status: "applied"}, nil
}

// apply writes the change in ACS (every replica sees it on the next
// request: the workspace's ZedToken is remembered) and audits it with the
// subject's roles before and after.
func (s *Service) apply(ctx context.Context, tenant string, op Op, sub Subject, role workspacerole.Role, key, by, approvedBy string) error {
	before, err := s.rolesOf(ctx, tenant, sub)
	if err != nil {
		return err
	}
	h := holding(sub, role)
	var grants, removals []acs.RoleHolding
	if op == OpGrant {
		grants = []acs.RoleHolding{h}
	} else {
		removals = []acs.RoleHolding{h}
	}
	if _, err := s.store.WriteRoles(ctx, tenant, grants, removals, "role-"+key); err != nil {
		return acsError(err)
	}
	after := slices.DeleteFunc(slices.Clone(before), func(r workspacerole.Role) bool { return r == role })
	if op == OpGrant {
		after = append(after, role)
	}
	extra := map[string]any{"subject_type": sub.Type, "role": string(role), "by": by}
	if approvedBy != "" {
		extra["approved_by"] = approvedBy
	}
	action := "workspace_role.granted"
	if op == OpRevoke {
		action = "workspace_role.revoked"
	}
	return s.audit.Change(ctx, "workspace_role", sub.Type+":"+sub.ID, action, map[string]any{"roles": before}, map[string]any{"roles": after}, extra)
}

func (s *Service) rolesOf(ctx context.Context, tenant string, sub Subject) ([]workspacerole.Role, error) {
	hs, err := s.store.Holdings(ctx, tenant)
	if err != nil {
		return nil, acsError(err)
	}
	out := []workspacerole.Role{}
	for _, h := range hs {
		if h.Subject.Type == sub.Type && h.Subject.ID == sub.ID {
			out = append(out, h.Role)
		}
	}
	return out, nil
}

// Approve applies a pending request, as a second administrator: never the
// one who asked, never the person it changes, not after it expired.
func (s *Service) Approve(ctx context.Context, actor access.Principal, id string) (Result, error) {
	r, err := s.pending(ctx, actor.TenantID, id)
	if err != nil {
		return Result{}, err
	}
	if r.RequestedBy == actor.Subject {
		return Result{}, apperrors.NewAppError(apperrors.KindForbidden, apperrors.CodeFourEyesRequired, "a second administrator approves the change")
	}
	if r.Subject.Type == workspacerole.UserType && r.Subject.ID == actor.Subject {
		return Result{}, apperrors.NewAppError(apperrors.KindForbidden, "CANNOT_SELF_ASSIGN", "you cannot approve a change to your own MailOS roles")
	}
	if err := s.validate(ctx, actor, r.Op, r.Subject, r.Role); err != nil {
		return Result{}, err
	}
	if err := s.requests.Decide(ctx, actor.TenantID, r.ID, StatusApproved, actor.Subject, s.now().UTC()); err != nil {
		return Result{}, decideError(err)
	}
	if err := s.apply(ctx, actor.TenantID, r.Op, r.Subject, r.Role, r.ID, r.RequestedBy, actor.Subject); err != nil {
		return Result{}, err
	}
	r.Status = StatusApproved
	return Result{Status: "applied", Request: &r}, nil
}

// Reject closes a pending request without applying it (the requester may
// withdraw their own).
func (s *Service) Reject(ctx context.Context, actor access.Principal, id string) (Result, error) {
	r, err := s.pending(ctx, actor.TenantID, id)
	if err != nil {
		return Result{}, err
	}
	if err := s.requests.Decide(ctx, actor.TenantID, r.ID, StatusRejected, actor.Subject, s.now().UTC()); err != nil {
		return Result{}, decideError(err)
	}
	r.Status = StatusRejected
	if err := s.audit.Change(ctx, "workspace_role", r.Subject.Type+":"+r.Subject.ID, "workspace_role.rejected", nil, r, nil); err != nil {
		return Result{}, err
	}
	return Result{Status: StatusRejected, Request: &r}, nil
}

func (s *Service) pending(ctx context.Context, tenant, id string) (Request, error) {
	if uuid.Validate(id) != nil {
		return Request{}, apperrors.NotFound("request not found")
	}
	r, err := s.requests.Get(ctx, tenant, id)
	if errors.Is(err, ErrNoRequest) {
		return Request{}, apperrors.NotFound("request not found")
	}
	if err != nil {
		return Request{}, err
	}
	if r.Status != StatusPending || !s.now().Before(r.ExpiresAt) {
		return Request{}, apperrors.Conflict("the request is no longer pending")
	}
	return r, nil
}

func decideError(err error) error {
	if errors.Is(err, ErrNotPending) {
		return apperrors.Conflict(err.Error())
	}
	return err
}
