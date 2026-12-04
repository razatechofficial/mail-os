package fakeacs

import (
	"context"
	"sync"

	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
)

// Static is the tenant plane's decision for tests that do not need the
// gRPC fake: every person holds Roles in an enabled workspace they are a
// member of (ManageRoles when Manager), unless Err says ACS answered
// otherwise (acs.ErrNotEnabled, acs.ErrUnavailable...). It implements the
// guard's and the gRPC service's Workspace, and records each decision.
type Static struct {
	Roles   []workspacerole.Role
	Manager bool
	Err     error

	mu    sync.Mutex
	asked [][]workspacerole.Permission
}

// Holding is a Static where the person holds roles.
func Holding(roles ...workspacerole.Role) *Static { return &Static{Roles: roles} }

// DecideEach answers perms from the role table.
func (s *Static) DecideEach(_ context.Context, _, _ string, perms []workspacerole.Permission) ([]bool, error) {
	s.mu.Lock()
	s.asked = append(s.asked, append([]workspacerole.Permission(nil), perms...))
	s.mu.Unlock()
	if s.Err != nil {
		return nil, s.Err
	}
	out := make([]bool, len(perms))
	for i, p := range perms {
		switch p {
		case workspacerole.ManageRoles:
			out[i] = s.Manager
		case workspacerole.Enabled, workspacerole.InWorkspace:
			out[i] = true
		default:
			out[i] = workspacerole.Grants(s.Roles, p)
		}
	}
	return out, nil
}

// Asked lists the permission sets asked, one per decision.
func (s *Static) Asked() [][]workspacerole.Permission {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]workspacerole.Permission(nil), s.asked...)
}

// People is the tenant plane for handler tests that mint tokens for
// several people: each (tenant, subject) holds the roles Set gave it in an
// enabled workspace; anyone else is not in the tenant
// (acs.ErrSubjectNotInTenant, a 404).
type People struct {
	mu    sync.Mutex
	roles map[string][]workspacerole.Role
}

// Set makes subject a member of tenant holding exactly roles.
func (p *People) Set(tenant, subject string, roles ...workspacerole.Role) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.roles == nil {
		p.roles = map[string][]workspacerole.Role{}
	}
	p.roles[tenant+"/"+subject] = append([]workspacerole.Role{}, roles...)
}

// DecideEach answers perms for the person from the role table.
func (p *People) DecideEach(ctx context.Context, tenant, subject string, perms []workspacerole.Permission) ([]bool, error) {
	p.mu.Lock()
	roles, ok := p.roles[tenant+"/"+subject]
	p.mu.Unlock()
	if !ok {
		return nil, acs.ErrSubjectNotInTenant
	}
	return (&Static{Roles: roles}).DecideEach(ctx, tenant, subject, perms)
}
