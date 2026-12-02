package access

import (
	"errors"
	"testing"
	"time"
)

// allTenantPermissions are the tenant routes' permissions a console user
// can hold (services and spa users are the application registry's).
var allTenantPermissions = []Permission{
	PermTemplatesRead, PermTemplatesEdit, PermTemplatesPublish, PermTemplatesTest, PermTemplatesDelete, PermBrandingEdit,
	PermProvidersRead, PermProvidersManage, PermProvidersTest, PermDomainsRead, PermDomainsManage,
	PermWebhooksRead, PermWebhooksManage, PermSettingsRead, PermSettingsManage, PermRolesView,
	PermMessagesRead, PermMessageBodies, PermMessagesOperate, PermMessagesSend,
	PermSuppressionsRead, PermSuppressionsEdit, PermContactsRead, PermContactsManage,
	PermCampaignsRead, PermCampaignsManage, PermAnalyticsRead, PermApplicationsRead, PermApplicationsManage,
	PermAuditRead, PermAuditExport,
}

// TestOperationClasses: every tenant permission has a tenant class; the
// sensitive class is exactly today's eight step-up permissions; reads
// change nothing.
func TestOperationClasses(t *testing.T) {
	sensitive := map[Permission]bool{
		PermProvidersManage: true, PermDomainsManage: true, PermWebhooksManage: true, PermTemplatesPublish: true,
		PermMessageBodies: true, PermAuditExport: true, PermSettingsManage: true, PermApplicationsManage: true,
	}
	for _, p := range allTenantPermissions {
		c := ClassOf(p)
		switch {
		case sensitive[p] && c != ClassTenantSensitive:
			t.Errorf("%s is %s, want tenant_sensitive", p, c)
		case !sensitive[p] && c == ClassTenantSensitive:
			t.Errorf("%s is tenant_sensitive", p)
		case c != ClassTenantRead && c != ClassTenantWrite && c != ClassTenantSensitive:
			t.Errorf("%s has no tenant class: %q", p, c)
		}
		if c == ClassTenantRead && len(p) > 5 && p[len(p)-5:] != ":read" && p != PermRolesView {
			t.Errorf("%s is a read but its name says otherwise", p)
		}
	}
	if ClassOf(PermTemplatesEdit) != ClassTenantWrite || ClassOf(PermMessagesSend) != ClassTenantWrite {
		t.Error("writes are not tenant_write")
	}
}

// TestOperationTable: one test per row of the table as data (AT-24).
func TestOperationTable(t *testing.T) {
	o, err := NewOperations(TenantAssurance{Floor: ACRMFA, SessionMaxAge: 12 * time.Hour, SensitiveACR: ACRMFA, SensitiveMaxAge: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	want := map[Class]Requirement{
		ClassTenantRead:        {ACRMFA, 12 * time.Hour},
		ClassTenantWrite:       {ACRMFA, 12 * time.Hour},
		ClassTenantSensitive:   {ACRMFA, 5 * time.Minute},
		ClassPlatformRead:      {ACRPhishingResistant, 8 * time.Hour},
		ClassPlatformWrite:     {ACRPhishingResistant, 15 * time.Minute},
		ClassPlatformSensitive: {ACRAAL3, 5 * time.Minute},
	}
	for _, c := range Classes {
		t.Run(string(c), func(t *testing.T) {
			got, ok := o.Requirement(c)
			if !ok || got != want[c] {
				t.Fatalf("row = %+v %v, want %+v", got, ok, want[c])
			}
			now := time.Now()
			// Below the class's minimum acr: challenged with its acr (AT-24).
			weak := Principal{Kind: KindUser, ACR: ACRPassword, AuthTime: now.Add(-time.Minute)}
			var ae *AssuranceError
			if err := o.Assure(weak, c, now); !errors.As(err, &ae) || !ae.Weak || ae.ACR != want[c].ACR {
				t.Errorf("password sign-in: %v", err)
			}
			// Stale auth_time: challenged with max_age (AT-25).
			stale := Principal{Kind: KindUser, ACR: ACRAAL3, AuthTime: now.Add(-want[c].MaxAge - time.Second)}
			if err := o.Assure(stale, c, now); !errors.As(err, &ae) || !ae.Stale || ae.Weak || ae.MaxAge != want[c].MaxAge {
				t.Errorf("stale sign-in: %v", err)
			}
			// A fresh aal3 sign-in meets every class (AT-70).
			if err := o.Assure(Principal{Kind: KindUser, ACR: ACRAAL3, AuthTime: now}, c, now); err != nil {
				t.Errorf("aal3: %v", err)
			}
		})
	}
	if _, ok := o.Requirement("tenant_other"); ok {
		t.Fatal("a class outside the table has a row")
	}
	if err := o.Assure(Principal{ACR: ACRAAL3, AuthTime: time.Now()}, "tenant_other", time.Now()); !errors.Is(err, ErrUnknownClass) {
		t.Fatalf("unknown class: %v", err)
	}
}

// TestDefaultOperationsKeepContract: without TENANT_* the floor is today's
// (none) and the sensitive class is a second factor within 5 minutes.
func TestDefaultOperationsKeepContract(t *testing.T) {
	var zero Operations
	now := time.Now()
	old := Principal{Kind: KindUser, ACR: ACRPassword, AuthTime: now.Add(-48 * time.Hour)}
	for _, c := range []Class{ClassTenantRead, ClassTenantWrite} {
		if err := zero.Assure(old, c, now); err != nil {
			t.Errorf("%s with no floor: %v", c, err)
		}
	}
	if err := zero.Assure(Principal{ACR: ACRMFA, AuthTime: now.Add(-6 * time.Minute)}, ClassTenantSensitive, now); err == nil {
		t.Error("sensitive with a 6-minute-old sign-in allowed")
	}
	if err := zero.Assure(Principal{ACR: ACRMFA, AuthTime: now.Add(-4 * time.Minute)}, ClassTenantSensitive, now); err != nil {
		t.Errorf("sensitive with a fresh MFA sign-in: %v", err)
	}
}

// TestACRRank: AT-26 and AT-70 by rank, AT-41 for phrh and unknown values.
func TestACRRank(t *testing.T) {
	o := DefaultOperations()
	now := time.Now()
	at := func(acr string) Principal { return Principal{Kind: KindUser, ACR: acr, AuthTime: now} }
	// AT-26: a phishing-resistant token on an mfa operation is allowed; an
	// mfa token on a phishing-resistant operation is challenged.
	if err := o.Assure(at(ACRPhishingResistant), ClassTenantSensitive, now); err != nil {
		t.Errorf("PR on mfa: %v", err)
	}
	if err := o.Assure(at(ACRMFA), ClassPlatformRead, now); err == nil {
		t.Error("mfa on a phishing-resistant operation allowed")
	}
	// AT-36: an aal3 operation with a phishing-resistant token is challenged.
	var ae *AssuranceError
	if err := o.Assure(at(ACRPhishingResistant), ClassPlatformSensitive, now); !errors.As(err, &ae) || ae.ACR != ACRAAL3 {
		t.Errorf("PR on aal3: %v", err)
	}
	// AT-41: the EAP phrh alias and unknown values meet nothing.
	for _, acr := range []string{"phrh", "phr", "urn:openid:eap:acr:phrh", "urn:iam:acr:aal2", "URN:IAM:ACR:AAL3", "0", ""} {
		if ACRRank(acr) != 0 {
			t.Errorf("rank(%q) = %d", acr, ACRRank(acr))
		}
		if err := o.Assure(at(acr), ClassTenantSensitive, now); err == nil {
			t.Errorf("%q met the mfa class", acr)
		}
	}
	for want, acr := range []string{"", ACRPassword, ACRMFA, ACRPhishingResistant, ACRAAL3} {
		if acr != "" && ACRRank(acr) != want {
			t.Errorf("rank(%s) = %d, want %d", acr, ACRRank(acr), want)
		}
	}
}

// A delegated token never proves its subject signed in: refused on the
// sensitive classes without a challenge; reads and writes are unaffected.
func TestDelegatedTokens(t *testing.T) {
	o := DefaultOperations()
	now := time.Now()
	p := Principal{Kind: KindUser, ACR: ACRMFA, AuthTime: now, Delegated: true}
	if err := o.Assure(p, ClassTenantSensitive, now); !errors.Is(err, ErrStepUpDelegated) {
		t.Fatalf("delegated sensitive: %v", err)
	}
	if err := o.Assure(p, ClassTenantWrite, now); err != nil {
		t.Fatalf("delegated write: %v", err)
	}
}

func TestNewOperationsRefusesBadRows(t *testing.T) {
	for name, ta := range map[string]TenantAssurance{
		"unknown floor":           {Floor: "urn:other", SensitiveACR: ACRMFA, SensitiveMaxAge: time.Minute},
		"sensitive below floor":   {Floor: ACRPhishingResistant, SensitiveACR: ACRMFA, SensitiveMaxAge: time.Minute},
		"no sensitive acr":        {SensitiveMaxAge: time.Minute},
		"no sensitive max_age":    {SensitiveACR: ACRMFA},
		"negative session maxage": {SessionMaxAge: -time.Second, SensitiveACR: ACRMFA, SensitiveMaxAge: time.Minute},
	} {
		if _, err := NewOperations(ta); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
