package fakeacs

import (
	"testing"
	"time"

	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
)

// Product is the Console application the tests' MailOS keys enablement on.
const Product = "c0a5f1e2-7d3b-4e8a-8c19-5b6a7d8e9f01"

// Workspaces is the tenant plane for a test: the in-memory gRPC fake and
// MailOS's real acs.Workspace on it, for Product.
type Workspaces struct {
	ACS       *ACS
	Workspace *acs.Workspace
}

// NewWorkspaces serves an empty fake for the test.
func NewWorkspaces(t testing.TB) *Workspaces {
	t.Helper()
	f, conn := Dial(t)
	return &Workspaces{ACS: f, Workspace: &acs.Workspace{Client: acs.New(conn, time.Second), Product: Product}}
}

// Enable binds MailOS in tenant and enables it there, as the IAM's
// enablement does.
func (w *Workspaces) Enable(tenant string) {
	w.ACS.Bind(tenant)
	w.ACS.Enable(tenant, Product)
}

// Member makes user a member of tenant (enabled first) holding exactly
// roles.
func (w *Workspaces) Member(tenant, user string, roles ...workspacerole.Role) {
	w.Enable(tenant)
	w.ACS.AddMember(tenant, user, Member)
	w.ACS.SetRoles(tenant, user, roles...)
}

// Administrator makes user an administrator of tenant (the IAM's
// tenant#admin, so manage_roles) holding exactly roles.
func (w *Workspaces) Administrator(tenant, user string, roles ...workspacerole.Role) {
	w.Enable(tenant)
	w.ACS.AddMember(tenant, user, Admin)
	w.ACS.SetRoles(tenant, user, roles...)
}
