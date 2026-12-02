package workspaceroles

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"slices"
	"sort"

	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
)

// Report is a reconciliation of one workspace: the plan's rows (excluded
// holders, notes) and every difference found.
type Report struct {
	TenantID string
	// ZedToken is the token the reads were at least as fresh as.
	ZedToken string
	Rows     []Row
	// Missing and Extra count the person-level role differences
	// (missing_in_acs, extra_in_acs); CheckMismatches the permission
	// differences of the online check (check_missing, check_extra).
	Missing, Extra, CheckMismatches int
	// People is how many people the online check covered.
	People int
}

// Pass reports zero differences in both directions (the gate).
func (r Report) Pass() bool { return r.Missing == 0 && r.Extra == 0 && r.CheckMismatches == 0 }

// Reconcile compares ACS with what is effective today, offline (DEC-24:
// no request-path shadow).
type Reconcile struct {
	Workspace *acs.Workspace
	// Retry rides out ACS outages and its quota: a check per member, in
	// a large workspace, can exceed the binding's check rate.
	Retry Retry
}

// Run compares, at least as fresh as token (the backfill's newest
// ZedToken; "" for ACS's default):
//
//  1. Person-level roles: the snapshot's effective holders against ACS's
//     role tuples on the workspace, a team's tuple counted for each of the
//     team's members who is in the workspace (MailOS readiness §1.9).
//  2. Permissions online: for every member of the workspace in the
//     snapshot, ACS's answer for each role permission (CheckBulk, with
//     membership and enablement) against the table for the roles they hold
//     today; manage_roles too when the snapshot gives the member's tenant
//     role.
func (rc Reconcile) Run(ctx context.Context, s Snapshot, p Plan, token string) (Report, error) {
	rep := Report{TenantID: s.TenantID, ZedToken: token, Rows: slices.Clone(p.Rows)}
	if s.TenantID != p.TenantID {
		return rep, fmt.Errorf("reconcile: the plan is for another workspace")
	}
	ctx = acs.AtLeastAsFresh(ctx, token)
	ix := newIndex(s)

	var holdings []acs.RoleHolding
	err := rc.Retry.do(ctx, func() (err error) {
		holdings, err = rc.Workspace.Holdings(ctx, s.TenantID)
		return err
	})
	if err != nil {
		return rep, fmt.Errorf("reconcile: read the workspace's roles: %w", err)
	}
	inACS := map[workspacerole.Role]map[string]string{} // role → user → how
	add := func(role workspacerole.Role, user, how string) {
		if inACS[role] == nil {
			inACS[role] = map[string]string{}
		}
		if _, ok := inACS[role][user]; !ok {
			inACS[role][user] = how
		}
	}
	for _, h := range holdings {
		switch {
		case h.Subject.Type == workspacerole.UserType && h.Subject.Relation == "":
			if ix.member(h.Subject.ID) {
				add(h.Role, h.Subject.ID, "user tuple")
			}
		case h.Subject.Type == workspacerole.TeamType && h.Subject.Relation == workspacerole.TeamMemberRole:
			for _, u := range ix.teamMembers[h.Subject.ID] {
				if ix.member(u) {
					add(h.Role, u, "team "+h.Subject.ID)
				}
			}
		default:
			rep.Rows = append(rep.Rows, Row{Kind: KindExtra, Name: string(h.Role), Detail: "unexpected subject " + h.Subject.Type + ":" + h.Subject.ID})
			rep.Extra++
		}
	}
	for _, role := range workspacerole.Roles {
		for u := range p.Today[role] {
			if _, ok := inACS[role][u]; !ok {
				rep.Rows = append(rep.Rows, Row{Kind: KindMissing, Name: string(role), UserUUID: u})
				rep.Missing++
			}
		}
		for u, how := range inACS[role] {
			if !p.Today[role][u] {
				rep.Rows = append(rep.Rows, Row{Kind: KindExtra, Name: string(role), UserUUID: u, Detail: how})
				rep.Extra++
			}
		}
	}

	people := make([]string, 0, len(ix.members))
	for u := range ix.members {
		people = append(people, u)
	}
	sort.Strings(people)
	for _, u := range people {
		var roles []workspacerole.Role
		for _, role := range workspacerole.Roles {
			if p.Today[role][u] {
				roles = append(roles, role)
			}
		}
		want := workspacerole.PermissionsOf(roles)
		tenantRole := ix.members[u]
		if tenantRole == "owner" || tenantRole == "admin" {
			want = append(want, workspacerole.ManageRoles)
		}
		var got []workspacerole.Permission
		err := rc.Retry.do(ctx, func() (err error) {
			got, err = rc.Workspace.Capabilities(ctx, s.TenantID, u)
			return err
		})
		if err != nil {
			return rep, fmt.Errorf("reconcile: check %s: %w", u, err)
		}
		if tenantRole == "" {
			// The tenant role is unknown: manage_roles is not compared.
			got = slices.DeleteFunc(got, func(p workspacerole.Permission) bool { return p == workspacerole.ManageRoles })
		}
		for _, perm := range want {
			if !slices.Contains(got, perm) {
				rep.Rows = append(rep.Rows, Row{Kind: KindCheckMissing, Name: string(perm), UserUUID: u})
				rep.CheckMismatches++
			}
		}
		for _, perm := range got {
			if !slices.Contains(want, perm) {
				rep.Rows = append(rep.Rows, Row{Kind: KindCheckExtra, Name: string(perm), UserUUID: u})
				rep.CheckMismatches++
			}
		}
		rep.People++
	}
	sortRows(rep.Rows)
	return rep, nil
}

// WriteCSV writes rows as kind,name,user_uuid,detail with a header.
func WriteCSV(w io.Writer, rows []Row) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"kind", "name", "user_uuid", "detail"}); err != nil {
		return err
	}
	for _, r := range rows {
		if err := cw.Write([]string{r.Kind, r.Name, r.UserUUID, r.Detail}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
