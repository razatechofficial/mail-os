// Package workspacerole is the MailOS tenant plane's roles in ACS (IAM ADR
// 0001 D4 item 5, module v2): the six roles of mailos/workspace, today's
// IAM custom roles mailos_*, and the permissions the tenant routes are
// guarded by. ACS holds who has which role and answers every check; this
// package only names them, so MailOS, its tests and the migration tools
// agree with authz/module.zed (TestPermissionsMatchModule) and with
// domain/access's role table (TestTableIsTodaysRoles: no access change).
package workspacerole

import (
	"slices"
	"strings"

	"github.com/razatechofficial/mail-os/domain/access"
)

// Role is a workspace role (an ACS relation on mailos/workspace:<tenant>).
type Role string

// The six roles, most privileged first (access.Roles' order).
const (
	Admin             Role = "admin"
	TemplateEditor    Role = "template_editor"
	TemplatePublisher Role = "template_publisher"
	Operator          Role = "operator"
	Auditor           Role = "auditor"
	Viewer            Role = "viewer"
)

// Roles lists every role.
var Roles = []Role{Admin, TemplateEditor, TemplatePublisher, Operator, Auditor, Viewer}

// Parse reports whether s names a role.
func Parse(s string) (Role, bool) {
	r := Role(s)
	return r, slices.Contains(Roles, r)
}

// Relation is the role's ACS relation.
func (r Role) Relation() string { return string(r) }

// iamPrefix starts the names of the IAM custom roles the roles come from.
const iamPrefix = "mailos_"

// IAMRole is the IAM custom role the role is migrated from (mailos_admin).
func (r Role) IAMRole() string { return iamPrefix + string(r) }

// FromIAMRole maps an IAM custom role name back to its role.
func FromIAMRole(name string) (Role, bool) {
	rest, ok := strings.CutPrefix(name, iamPrefix)
	if !ok {
		return "", false
	}
	return Parse(rest)
}

// ACS names. The object ID is the workspace's tenant UUID, in that
// tenant's scope.
const (
	ObjectType = "mailos/workspace"
	// TenantRelation and EnablementRelation are the workspace's structure:
	// tenant:<tid> and product_enablement:<tid>_<console application>.
	TenantRelation     = "tenant"
	EnablementRelation = "enablement"
	// UserType and TeamType are the role subjects: user:<uuid> and the
	// team userset team:<uuid>#member.
	UserType       = "user"
	TeamType       = "team"
	TeamMemberRole = "member"
	// TenantType and EnablementType are the structure's core subjects.
	TenantType     = "tenant"
	EnablementType = "product_enablement"
)

// EnablementID is the product_enablement object of the product (its
// Console application) in tenant: <tenant>_<product>.
func EnablementID(tenant, product string) string { return tenant + "_" + product }

// Permission is a mailos/workspace permission.
type Permission string

// Permissions outside the role table: whether MailOS is enabled for the
// workspace, membership with enablement, and who assigns the roles.
const (
	Enabled     Permission = "enabled"
	InWorkspace Permission = "in_workspace"
	// ManageRoles is the workspace's owners and admins
	// (tenant->manage_products): it decides who assigns the roles and
	// grants no role permission.
	ManageRoles Permission = "manage_roles"
)

// Role permissions: Access, EditRawHTML and one per access.Permission a
// role holds (Of).
const (
	// Access is any role: the tenant plane's entry gate.
	Access Permission = "access"
	// EditRawHTML is the template editor's raw-HTML mode (admin only).
	EditRawHTML Permission = "edit_raw_html"

	TemplatesRead      Permission = "templates_read"
	TemplatesEdit      Permission = "templates_edit"
	TemplatesPublish   Permission = "templates_publish"
	TemplatesTest      Permission = "templates_test"
	TemplatesDelete    Permission = "templates_delete"
	BrandingEdit       Permission = "branding_edit"
	ProvidersRead      Permission = "providers_read"
	ProvidersManage    Permission = "providers_manage"
	ProvidersTest      Permission = "providers_test"
	DomainsRead        Permission = "domains_read"
	DomainsManage      Permission = "domains_manage"
	WebhooksRead       Permission = "webhooks_read"
	WebhooksManage     Permission = "webhooks_manage"
	SettingsRead       Permission = "settings_read"
	SettingsManage     Permission = "settings_manage"
	RolesView          Permission = "roles_view"
	MessagesRead       Permission = "messages_read"
	MessagesReadBody   Permission = "messages_read_body"
	MessagesOperate    Permission = "messages_operate"
	MessagesSend       Permission = "messages_send"
	SuppressionsRead   Permission = "suppressions_read"
	SuppressionsManage Permission = "suppressions_manage"
	ContactsRead       Permission = "contacts_read"
	ContactsManage     Permission = "contacts_manage"
	CampaignsRead      Permission = "campaigns_read"
	CampaignsManage    Permission = "campaigns_manage"
	AnalyticsRead      Permission = "analytics_read"
	ApplicationsRead   Permission = "applications_read"
	ApplicationsManage Permission = "applications_manage"
	AuditRead          Permission = "audit_read"
	AuditExport        Permission = "audit_export"
)

// Of is the module permission of a route permission ("templates:read" →
// templates_read).
func Of(p access.Permission) Permission {
	if p == access.PermRolesManage {
		return ManageRoles
	}
	return Permission(strings.ReplaceAll(string(p), ":", "_"))
}

var readOnly = []Role{Admin, TemplateEditor, TemplatePublisher, Operator, Auditor, Viewer}

// Permissions is the tenant plane's table: each role permission and the
// roles that reach it, within the workspace (membership and enablement,
// which ACS adds). It equals today's access.rolePermissions.
var Permissions = []struct {
	Permission Permission
	Roles      []Role
}{
	{Access, readOnly},
	{TemplatesRead, readOnly},
	{ProvidersRead, readOnly},
	{DomainsRead, readOnly},
	{WebhooksRead, readOnly},
	{SettingsRead, readOnly},
	{MessagesRead, readOnly},
	{SuppressionsRead, readOnly},
	{ContactsRead, readOnly},
	{CampaignsRead, readOnly},
	{AnalyticsRead, readOnly},
	{ApplicationsRead, readOnly},

	{TemplatesEdit, []Role{Admin, TemplateEditor}},
	{TemplatesPublish, []Role{Admin, TemplatePublisher}},
	{TemplatesTest, []Role{Admin, TemplateEditor, TemplatePublisher}},
	{MessagesReadBody, []Role{Admin, Operator, Auditor}},
	{MessagesOperate, []Role{Admin, Operator}},
	{MessagesSend, []Role{Admin, Operator}},
	{SuppressionsManage, []Role{Admin, Operator}},
	{ContactsManage, []Role{Admin, Operator}},
	{CampaignsManage, []Role{Admin, Operator}},
	{AuditRead, []Role{Admin, Auditor}},
	{AuditExport, []Role{Admin, Auditor}},

	{TemplatesDelete, []Role{Admin}},
	{BrandingEdit, []Role{Admin}},
	{ProvidersManage, []Role{Admin}},
	{ProvidersTest, []Role{Admin}},
	{DomainsManage, []Role{Admin}},
	{WebhooksManage, []Role{Admin}},
	{SettingsManage, []Role{Admin}},
	{RolesView, []Role{Admin}},
	{ApplicationsManage, []Role{Admin}},
	{EditRawHTML, []Role{Admin}},
}

// Checkable reports whether p is a mailos/workspace permission MailOS
// checks for a person: a role permission or ManageRoles. A route
// permission outside it (events:dispatch, messages:send_self) is the
// application registry's and no person holds it.
func Checkable(p Permission) bool {
	if p == ManageRoles {
		return true
	}
	for _, row := range Permissions {
		if row.Permission == p {
			return true
		}
	}
	return false
}

// AllPermissions lists every role permission, in the table's order.
func AllPermissions() []Permission {
	out := make([]Permission, len(Permissions))
	for i, p := range Permissions {
		out[i] = p.Permission
	}
	return out
}

// Grants reports whether holding any of roles reaches perm (per the table).
func Grants(roles []Role, perm Permission) bool {
	for _, p := range Permissions {
		if p.Permission == perm {
			return slices.ContainsFunc(roles, func(r Role) bool { return slices.Contains(p.Roles, r) })
		}
	}
	return false
}

// RolesWithin lists the roles whose every permission is among perms, in
// Roles' order: the roles a person's capabilities amount to, for display
// (/me's relations). An administrator's capabilities include every
// role's; a team grant counts like a direct one.
func RolesWithin(perms []Permission) []Role {
	var out []Role
	for _, r := range Roles {
		all := true
		for _, p := range PermissionsOf([]Role{r}) {
			if !slices.Contains(perms, p) {
				all = false
				break
			}
		}
		if all {
			out = append(out, r)
		}
	}
	return out
}

// PermissionsOf is the role permissions the roles reach, in the table's
// order.
func PermissionsOf(roles []Role) []Permission {
	var out []Permission
	for _, p := range Permissions {
		if Grants(roles, p.Permission) {
			out = append(out, p.Permission)
		}
	}
	return out
}
