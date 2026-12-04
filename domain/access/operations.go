package access

import (
	"errors"
	"fmt"
	"time"
)

// Class is an operation's class in the operation table (IAM ADR 0001 D9,
// OD-8): its context and how strong and how recent the sign-in behind the
// token must be. The table is data: one row per class, a class per
// permission.
type Class string

// Operation classes.
const (
	ClassTenantRead        Class = "tenant_read"
	ClassTenantWrite       Class = "tenant_write"
	ClassTenantSensitive   Class = "tenant_sensitive"
	ClassPlatformRead      Class = "platform_read"
	ClassPlatformWrite     Class = "platform_write"
	ClassPlatformSensitive Class = "platform_sensitive"
)

// Classes lists every class, tenant first.
var Classes = []Class{ClassTenantRead, ClassTenantWrite, ClassTenantSensitive,
	ClassPlatformRead, ClassPlatformWrite, ClassPlatformSensitive}

// Requirement is a class's minimum acr (by rank; "" is none) and the
// oldest sign-in it accepts (auth_time within MaxAge; 0 leaves the age to
// the console's and the IAM's session limits).
type Requirement struct {
	ACR    string
	MaxAge time.Duration
}

// sensitivePermissions are the tenant-sensitive class (contract §5):
// credential, domain and DKIM changes, publishing, reading or exporting
// message bodies, audit export, the security settings themselves, the
// applications that decide which clients may send, and who holds a
// MailOS role.
var sensitivePermissions = map[Permission]bool{
	PermRolesManage:        true,
	PermProvidersManage:    true,
	PermDomainsManage:      true,
	PermWebhooksManage:     true,
	PermTemplatesPublish:   true,
	PermMessageBodies:      true,
	PermAuditExport:        true,
	PermSettingsManage:     true,
	PermApplicationsManage: true,
}

// readPermissions change nothing.
var readPermissions = map[Permission]bool{
	PermTemplatesRead: true, PermProvidersRead: true, PermDomainsRead: true, PermWebhooksRead: true,
	PermSettingsRead: true, PermRolesView: true, PermMessagesRead: true, PermSuppressionsRead: true,
	PermContactsRead: true, PermCampaignsRead: true, PermAnalyticsRead: true, PermApplicationsRead: true,
	PermAuditRead: true,
}

// ClassOf is a tenant route permission's class: sensitive, read (it
// changes nothing), or write.
func ClassOf(p Permission) Class {
	switch {
	case sensitivePermissions[p]:
		return ClassTenantSensitive
	case readPermissions[p]:
		return ClassTenantRead
	}
	return ClassTenantWrite
}

// TenantAssurance is the deployment's tenant rows (config STEP_UP_* and
// TENANT_*): the floor of every tenant read and write, and the sensitive
// class's acr and max_age.
type TenantAssurance struct {
	// Floor is the tenant read and write minimum acr; "" keeps today's
	// rule (none). DEC-15: urn:iam:acr:mfa once the IAM's access policy
	// for the console requires MFA in every enabled workspace.
	Floor string
	// SessionMaxAge bounds auth_time on tenant reads and writes; 0 leaves
	// it to the session limits.
	SessionMaxAge time.Duration
	// SensitiveACR and SensitiveMaxAge are the tenant-sensitive class.
	SensitiveACR    string
	SensitiveMaxAge time.Duration
}

// DefaultTenantAssurance is contract §5: no floor on reads and writes,
// and a second factor within 5 minutes for the sensitive class.
var DefaultTenantAssurance = TenantAssurance{SensitiveACR: ACRMFA, SensitiveMaxAge: 5 * time.Minute}

// Platform rows (ADR D9): phishing-resistant within the platform session
// for reads, 15 minutes for writes, and verified AAL3 within 5 minutes,
// fail closed, for the sensitive class.
var platformRows = map[Class]Requirement{
	ClassPlatformRead:      {ACR: ACRPhishingResistant, MaxAge: 8 * time.Hour},
	ClassPlatformWrite:     {ACR: ACRPhishingResistant, MaxAge: 15 * time.Minute},
	ClassPlatformSensitive: {ACR: ACRAAL3, MaxAge: 5 * time.Minute},
}

// Operations is the operation table.
type Operations struct {
	rows map[Class]Requirement
}

// NewOperations builds the table from the tenant rows. The sensitive
// class needs a ranked acr at least the floor and a max_age; the floor is
// "" or a ranked acr.
func NewOperations(t TenantAssurance) (Operations, error) {
	if t.Floor != "" && acrRank(t.Floor) == 0 {
		return Operations{}, fmt.Errorf("access: the tenant acr floor %q is not an acr the IAM asserts", t.Floor)
	}
	if acrRank(t.SensitiveACR) == 0 || acrRank(t.SensitiveACR) < acrRank(t.Floor) {
		return Operations{}, fmt.Errorf("access: the sensitive acr %q must be an acr at least the floor", t.SensitiveACR)
	}
	if t.SensitiveMaxAge <= 0 || t.SessionMaxAge < 0 {
		return Operations{}, errors.New("access: the sensitive class needs a max_age, and the session max_age is not negative")
	}
	rows := map[Class]Requirement{
		ClassTenantRead:      {ACR: t.Floor, MaxAge: t.SessionMaxAge},
		ClassTenantWrite:     {ACR: t.Floor, MaxAge: t.SessionMaxAge},
		ClassTenantSensitive: {ACR: t.SensitiveACR, MaxAge: t.SensitiveMaxAge},
	}
	for c, r := range platformRows {
		rows[c] = r
	}
	return Operations{rows: rows}, nil
}

// DefaultOperations is the table of DefaultTenantAssurance.
func DefaultOperations() Operations {
	o, err := NewOperations(DefaultTenantAssurance)
	if err != nil {
		panic(err)
	}
	return o
}

// Requirement is class's row. A zero table is DefaultOperations; a class
// outside the table is refused, never served without a requirement.
func (o Operations) Requirement(c Class) (Requirement, bool) {
	if o.rows == nil {
		o = DefaultOperations()
	}
	r, ok := o.rows[c]
	return r, ok
}

// ErrUnknownClass refuses an operation outside the table.
var ErrUnknownClass = errors.New("the operation has no class in the operation table")

// AssuranceError is a permitted caller whose sign-in is too weak (Weak)
// or too old (Stale) for the operation: RFC 9470 §3 answers 401
// insufficient_user_authentication with the requirement's acr_values
// and max_age.
type AssuranceError struct {
	Requirement
	Weak, Stale bool
}

func (e *AssuranceError) Error() string {
	switch {
	case e.Weak && e.Stale:
		return "a more recent and stronger sign-in is required"
	case e.Weak:
		return "a stronger sign-in is required"
	}
	return "a more recent sign-in is required"
}

// Assure judges p's sign-in for class at now (D12 step 5, after the
// permission): acr by rank, then auth_time within max_age; a token
// without auth_time never meets a max_age. A delegated token (RFC 8693
// act) never proves the subject signed in, so the sensitive classes refuse
// it outright (ErrStepUpDelegated): a new sign-in cannot help.
func (o Operations) Assure(p Principal, c Class, now time.Time) error {
	req, ok := o.Requirement(c)
	if !ok {
		return ErrUnknownClass
	}
	if p.Delegated && (c == ClassTenantSensitive || c == ClassPlatformSensitive) {
		return ErrStepUpDelegated
	}
	e := &AssuranceError{Requirement: req}
	e.Weak = req.ACR != "" && !ACRSatisfies(p.ACR, req.ACR)
	e.Stale = req.MaxAge > 0 && (p.AuthTime.IsZero() || now.Sub(p.AuthTime) > req.MaxAge)
	if e.Weak || e.Stale {
		return e
	}
	return nil
}
