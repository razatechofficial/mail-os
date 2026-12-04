package platformrole

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/razatechofficial/mail-os/domain/access"
)

// The table here and authz/module.zed say the same thing: every role is an
// expiring relation with an eligibility twin, and every permission is the
// union of exactly the roles the table lists.
func TestPermissionsMatchModule(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "authz", "module.zed"))
	if err != nil {
		t.Fatal(err)
	}
	// Only mailos/platform's block: the module also holds the tenant plane
	// (mailos/workspace, domain/workspacerole).
	block := regexp.MustCompile(`(?s)definition mailos/platform \{(.*?)\n\}`).FindStringSubmatch(string(raw))
	if block == nil {
		t.Fatal("module.zed: no definition mailos/platform")
	}
	zed := block[1]
	for _, r := range Roles {
		if !regexp.MustCompile(`(?m)^\s*relation ` + r.Relation() + `: user with expiration$`).MatchString(zed) {
			t.Errorf("module.zed: %s is not an expiring user relation", r)
		}
		if !regexp.MustCompile(`(?m)^\s*relation ` + r.EligibleRelation() + `: user$`).MatchString(zed) {
			t.Errorf("module.zed: %s is not a plain user relation", r.EligibleRelation())
		}
	}
	// A term is an activation relation or an earlier permission (operate =
	// view_overview, DEC-22), which stands for that permission's roles.
	defined := map[string][]Role{}
	for _, m := range regexp.MustCompile(`(?m)^\s*permission (\w+) = (.+)$`).FindAllStringSubmatch(zed, -1) {
		var roles []Role
		for _, term := range strings.Split(m[2], "+") {
			term = strings.TrimSpace(term)
			if earlier, ok := defined[term]; ok {
				roles = append(roles, earlier...)
				continue
			}
			r, ok := Parse(term)
			if !ok {
				t.Errorf("module.zed: permission %s uses %q, not an activation relation or an earlier permission", m[1], term)
			}
			roles = append(roles, r)
		}
		defined[m[1]] = roles
	}
	if len(defined) != len(Permissions) {
		t.Errorf("module.zed defines %d permissions, the table %d", len(defined), len(Permissions))
	}
	for _, p := range Permissions {
		got := defined[string(p.Permission)]
		want := slices.Clone(p.Roles)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: module.zed %v, table %v", p.Permission, got, want)
		}
	}
}

// Contract C5: owner, template publisher and key custodian 4 h with a
// second approver; the others 8 h; none past ACS's 8 h horizon.
func TestMaxActivation(t *testing.T) {
	for _, r := range Roles {
		want := 8 * time.Hour
		if r == Owner || r == TemplatePublisher || r == KeyCustodian {
			want = 4 * time.Hour
		}
		if r.MaxActivation() != want || r.MaxActivation() > MaxActivationCeiling || r.NeedsSecondApprover() != (want == 4*time.Hour) {
			t.Errorf("%s: %s", r, r.MaxActivation())
		}
	}
}

func TestRoleOfRelation(t *testing.T) {
	if r, el, ok := RoleOfRelation("eligible_platform_support"); !ok || !el || r != Support {
		t.Fatal(r, el, ok)
	}
	if r, el, ok := RoleOfRelation("platform_auditor"); !ok || el || r != Auditor {
		t.Fatal(r, el, ok)
	}
	for _, bad := range []string{"eligible_", "platform", "eligible_mailos_admin", "viewer"} {
		if _, _, ok := RoleOfRelation(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

// No role reaches content (templates), keys and logs (audit) together.
func TestNoRoleSpansContentKeysAndLogs(t *testing.T) {
	content := []Permission{ViewTemplates, EditTemplates, PublishTemplates}
	logs := []Permission{ViewAudit, VerifyAudit, ExportAudit}
	any := func(r Role, ps []Permission) bool {
		return slices.ContainsFunc(ps, func(p Permission) bool { return Grants([]Role{r}, p) })
	}
	for _, r := range Roles {
		if any(r, content) && Grants([]Role{r}, ManageKeys) && any(r, logs) {
			t.Errorf("%s reaches content, keys and logs", r)
		}
	}
}

// DEC-22: operate is view_overview, every active role.
func TestOperateIsViewOverview(t *testing.T) {
	for _, r := range Roles {
		if !Grants([]Role{r}, Operate) || Grants([]Role{r}, Operate) != Grants([]Role{r}, ViewOverview) {
			t.Errorf("%s: operate %v, view_overview %v", r, Grants([]Role{r}, Operate), Grants([]Role{r}, ViewOverview))
		}
	}
	if Grants(nil, Operate) {
		t.Fatal("operate without a role")
	}
}

// The platform operation table (IAM ADR 0001 D9, MX2): every permission
// has a platform class of access's table; reads are phishing-resistant
// within 8 h, writes within 15 min, key management and publishing
// urn:iam:acr:aal3 within 5 min.
func TestOperationTable(t *testing.T) {
	ops := access.DefaultOperations()
	for _, p := range AllPermissions() {
		cl, ok := ClassOf(p)
		if _, has := ops.Requirement(cl); !ok || !has {
			t.Errorf("%s has no class in the operation table", p)
		}
		if read := strings.HasPrefix(string(p), "view_") || p == Operate; read != (cl == access.ClassPlatformRead) {
			t.Errorf("%s is %s", p, cl)
		}
	}
	for _, p := range []Permission{ManageKeys, PublishTemplates} {
		if cl, _ := ClassOf(p); cl != access.ClassPlatformSensitive {
			t.Errorf("%s is %s, want sensitive", p, cl)
		}
	}
	if _, ok := ClassOf("lockbox_approve"); ok {
		t.Fatal("an unknown permission has a class")
	}
	want := map[access.Class]access.Requirement{
		access.ClassPlatformRead:      {ACR: access.ACRPhishingResistant, MaxAge: 8 * time.Hour},
		access.ClassPlatformWrite:     {ACR: access.ACRPhishingResistant, MaxAge: 15 * time.Minute},
		access.ClassPlatformSensitive: {ACR: access.ACRAAL3, MaxAge: 5 * time.Minute},
	}
	for cl, w := range want {
		if got, ok := ops.Requirement(cl); !ok || got != w {
			t.Errorf("%s: %+v", cl, got)
		}
	}
}
