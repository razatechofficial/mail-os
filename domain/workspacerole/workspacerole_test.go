package workspacerole

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/razatechofficial/mail-os/domain/access"
)

// workspaceBlock is the body of definition mailos/workspace in module.zed.
func workspaceBlock(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "authz", "module.zed"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)definition mailos/workspace \{(.*?)\n\}`).FindStringSubmatch(string(raw))
	if m == nil {
		t.Fatal("module.zed: no definition mailos/workspace")
	}
	return m[1]
}

// modulePermissions maps each permission of the block to its expression.
func modulePermissions(block string) map[string]string {
	out := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^\s*permission (\w+) = (.+)$`).FindAllStringSubmatch(block, -1) {
		out[m[1]] = strings.TrimSpace(m[2])
	}
	return out
}

// The table here and authz/module.zed say the same thing: every role is a
// user or team#member relation; every role permission is exactly the
// table's roles, gated by in_workspace (directly, or through access); the
// structure and the role-free permissions are as the module comment says.
func TestPermissionsMatchModule(t *testing.T) {
	block := workspaceBlock(t)
	for _, r := range Roles {
		if !regexp.MustCompile(`(?m)^\s*relation ` + r.Relation() + `: user \| team#member$`).MatchString(block) {
			t.Errorf("module.zed: %s is not a user | team#member relation", r)
		}
	}
	for _, rel := range []string{`relation tenant: tenant`, `relation enablement: product_enablement`} {
		if !strings.Contains(block, rel) {
			t.Errorf("module.zed: missing %q", rel)
		}
	}
	if n := len(regexp.MustCompile(`(?m)^\s*relation `).FindAllString(block, -1)); n != len(Roles)+2 {
		t.Errorf("module.zed: %d relations, want the six roles and the structure", n)
	}

	perms := modulePermissions(block)
	fixed := map[string]string{
		string(Enabled):     "enablement->active",
		string(InWorkspace): "tenant->membership & enablement->active",
		string(ManageRoles): "tenant->manage_products & in_workspace",
	}
	for p, want := range fixed {
		if perms[p] != want {
			t.Errorf("%s = %q, want %q", p, perms[p], want)
		}
	}
	if len(perms) != len(Permissions)+len(fixed) {
		t.Errorf("module.zed defines %d permissions, the table %d and %d fixed", len(perms), len(Permissions), len(fixed))
	}
	gated := regexp.MustCompile(`^\(?([a-z_ +]+?)\)? & in_workspace$`)
	for _, p := range Permissions {
		expr, ok := perms[string(p.Permission)]
		if !ok {
			t.Errorf("module.zed: no permission %s", p.Permission)
			continue
		}
		var got []Role
		if expr == string(Access) {
			got = slices.Clone(Roles)
		} else {
			m := gated.FindStringSubmatch(expr)
			if m == nil {
				t.Errorf("%s = %q: not (roles) & in_workspace", p.Permission, expr)
				continue
			}
			for _, term := range strings.Split(m[1], "+") {
				r, ok := Parse(strings.TrimSpace(term))
				if !ok {
					t.Errorf("%s uses %q, not a role", p.Permission, strings.TrimSpace(term))
				}
				got = append(got, r)
			}
		}
		want := slices.Clone(p.Roles)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: module.zed %v, table %v", p.Permission, got, want)
		}
	}
}

// contractTable is contract §5's role table as domain/access held it
// before the tenant plane moved to ACS (rolePermissions at f607f96), kept
// here as the proof of no access change: each IAM custom role mailos_*
// and the route permissions it reached.
var contractTable = func() map[string][]access.Permission {
	readOnly := []access.Permission{
		access.PermTemplatesRead, access.PermProvidersRead, access.PermDomainsRead, access.PermWebhooksRead, access.PermSettingsRead,
		access.PermMessagesRead, access.PermSuppressionsRead, access.PermContactsRead, access.PermCampaignsRead, access.PermAnalyticsRead,
		access.PermApplicationsRead,
	}
	with := func(extra ...access.Permission) []access.Permission { return append(slices.Clone(readOnly), extra...) }
	return map[string][]access.Permission{
		"mailos_admin": with(access.PermTemplatesEdit, access.PermTemplatesPublish, access.PermTemplatesTest, access.PermTemplatesDelete,
			access.PermBrandingEdit, access.PermProvidersManage, access.PermProvidersTest, access.PermDomainsManage, access.PermWebhooksManage,
			access.PermSettingsManage, access.PermRolesView, access.PermMessageBodies, access.PermMessagesOperate, access.PermMessagesSend,
			access.PermSuppressionsEdit, access.PermContactsManage, access.PermCampaignsManage, access.PermApplicationsManage,
			access.PermAuditRead, access.PermAuditExport),
		"mailos_template_editor":    with(access.PermTemplatesEdit, access.PermTemplatesTest),
		"mailos_template_publisher": with(access.PermTemplatesPublish, access.PermTemplatesTest),
		"mailos_operator": with(access.PermMessagesOperate, access.PermMessagesSend, access.PermMessageBodies, access.PermSuppressionsEdit,
			access.PermContactsManage, access.PermCampaignsManage),
		"mailos_auditor": with(access.PermMessageBodies, access.PermAuditRead, access.PermAuditExport),
		"mailos_viewer":  slices.Clone(readOnly),
	}
}()

// No access change: each role reaches exactly what its IAM custom role
// reached (contractTable), plus the entry gate and, for the admin, the
// raw-HTML mode the template handler gave mailos_admin.
func TestTableIsTodaysRoles(t *testing.T) {
	if len(contractTable) != len(Roles) {
		t.Fatalf("the contract has %d roles, the module %d", len(contractTable), len(Roles))
	}
	var all []access.Permission
	for _, r := range Roles {
		perms, ok := contractTable[r.IAMRole()]
		if back, ok2 := FromIAMRole(r.IAMRole()); !ok || !ok2 || back != r {
			t.Fatalf("%s maps to %q", r.IAMRole(), back)
		}
		all = append(all, perms...)
		var want []Permission
		for _, p := range perms {
			want = append(want, Of(p))
		}
		want = append(want, Access)
		if r == Admin {
			want = append(want, EditRawHTML)
		}
		got := PermissionsOf([]Role{r})
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: module %v, contract %v", r, got, want)
		}
	}
	// Every role permission is a route permission (or the two above).
	for _, p := range AllPermissions() {
		if p == Access || p == EditRawHTML {
			continue
		}
		if !slices.ContainsFunc(all, func(a access.Permission) bool { return Of(a) == p }) {
			t.Errorf("%s is no role's route permission", p)
		}
		if !Checkable(p) {
			t.Errorf("%s is not checkable", p)
		}
	}
	for _, p := range []Permission{ManageRoles} {
		if !Checkable(p) {
			t.Errorf("%s is not checkable", p)
		}
	}
	for _, p := range []access.Permission{access.PermEventsDispatch, access.PermMessagesSendSelf} {
		if Checkable(Of(p)) {
			t.Errorf("%s (the registry's) is checkable for a person", p)
		}
	}
}

// RolesWithin: an administrator's capabilities amount to every role; a
// viewer's to the viewer only; nothing to nothing.
func TestRolesWithin(t *testing.T) {
	if got := RolesWithin(PermissionsOf([]Role{Admin})); !slices.Equal(got, Roles) {
		t.Errorf("admin: %v", got)
	}
	if got := RolesWithin(PermissionsOf([]Role{Viewer})); !slices.Equal(got, []Role{Viewer}) {
		t.Errorf("viewer: %v", got)
	}
	if got := RolesWithin(PermissionsOf([]Role{TemplateEditor, Auditor})); !slices.Equal(got, []Role{TemplateEditor, Auditor, Viewer}) {
		t.Errorf("editor and auditor: %v", got)
	}
	if got := RolesWithin([]Permission{ManageRoles}); got != nil {
		t.Errorf("manage_roles only: %v", got)
	}
}

// Never widen (MD-2): tenant->manage_products, which every owner and admin
// of the workspace holds, appears in manage_roles only; no role permission
// reaches it, and manage_roles is in no role's row.
func TestNoRolePermissionNamesManageProducts(t *testing.T) {
	for p, expr := range modulePermissions(workspaceBlock(t)) {
		if strings.Contains(expr, "manage_products") && p != string(ManageRoles) {
			t.Errorf("%s = %q names manage_products", p, expr)
		}
		if strings.Contains(expr, string(ManageRoles)) {
			t.Errorf("%s = %q builds on manage_roles", p, expr)
		}
		if strings.Contains(expr, "platform") {
			t.Errorf("%s = %q uses a platform arrow", p, expr)
		}
	}
	for _, p := range Permissions {
		if p.Permission == ManageRoles || p.Permission == Enabled || p.Permission == InWorkspace {
			t.Errorf("%s is in the role table", p.Permission)
		}
	}
}

func TestParse(t *testing.T) {
	if r, ok := FromIAMRole("mailos_template_publisher"); !ok || r != TemplatePublisher {
		t.Fatal(r, ok)
	}
	for _, bad := range []string{"admin", "mailos_", "mailos_sender", "platform_owner", "mailos_platform_owner"} {
		if _, ok := FromIAMRole(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
	if Of(access.PermMessageBodies) != MessagesReadBody || Of(access.PermSuppressionsEdit) != SuppressionsManage {
		t.Fatal("Of")
	}
	if EnablementID("t", "p") != "t_p" {
		t.Fatal("EnablementID")
	}
	if Grants([]Role{Viewer}, TemplatesEdit) || !Grants([]Role{Viewer, TemplateEditor}, TemplatesEdit) || Grants([]Role{Admin}, ManageRoles) {
		t.Fatal("Grants")
	}
}
