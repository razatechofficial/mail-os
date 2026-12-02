package access

import (
	"testing"
)

// A console user holds no permission in Principal: ACS decides each
// route (the guard asks), whatever the token carries.
func TestConsoleUsersHoldNothingHere(t *testing.T) {
	user := Principal{Kind: KindUser, Subject: "u1", TenantID: "t1", ACR: ACRMFA}
	for _, perm := range append(allTenantPermissions, PermEventsDispatch, PermMessagesSendSelf) {
		if user.Can(perm) {
			t.Errorf("a console user can %s without ACS", perm)
		}
	}
}

// A service may publish events and send; a spa browser user may only send
// to themselves.
func TestServiceAndSelfServicePermissions(t *testing.T) {
	svc := Principal{Kind: KindService, ClientID: "core"}
	for perm, want := range map[Permission]bool{
		PermEventsDispatch: true, PermMessagesSend: true, PermMessagesSendSelf: false,
		PermMessagesRead: false, PermApplicationsManage: false,
	} {
		if svc.Can(perm) != want {
			t.Errorf("service %s = %v", perm, !want)
		}
	}
	browser := Principal{Kind: KindUser, SelfService: true, Scopes: []string{"mailos.send.self"}}
	if !browser.Can(PermMessagesSendSelf) || browser.Can(PermMessagesSend) || browser.Can(PermTemplatesRead) {
		t.Fatal("a self-service principal holds more than send_self")
	}
	if !browser.HasScope("mailos.send.self") || browser.HasScope("openid") {
		t.Fatal("HasScope")
	}
	if ClassOf(PermApplicationsManage) != ClassTenantSensitive || ClassOf(PermApplicationsRead) != ClassTenantRead {
		t.Fatal("classes of the applications permissions")
	}
}

// A platform account holds no tenant permission at all: not as a service,
// not as a self-service user.
func TestPlatformPrincipalHasNoTenantPermission(t *testing.T) {
	for _, p := range []Principal{
		{Kind: KindPlatform, Subject: "u1"},
		{Kind: KindPlatform, Subject: "u1", TenantID: "t1"},
		{Kind: KindPlatform, Subject: "u1", SelfService: true, TenantID: "t1"},
	} {
		if !p.IsPlatform() || p.IsService() {
			t.Fatalf("kind of %+v", p)
		}
		for _, perm := range allTenantPermissions {
			if p.Can(perm) {
				t.Errorf("platform principal %+v can %s", p, perm)
			}
		}
		for _, perm := range []Permission{PermEventsDispatch, PermMessagesSend, PermMessagesSendSelf} {
			if p.Can(perm) {
				t.Errorf("platform principal can %s", perm)
			}
		}
		if p.Actor() != "u1" {
			t.Errorf("actor %q", p.Actor())
		}
	}
	if (Principal{Kind: KindUser}).IsPlatform() || (Principal{Kind: KindService}).IsPlatform() {
		t.Fatal("tenant principals reported as platform")
	}
}

// MX5: urn:iam:acr:aal3 satisfies every weaker request; nothing weaker
// satisfies it; the EAP phrh alias and unknown values satisfy nothing.
func TestACRSatisfiesAAL3(t *testing.T) {
	for _, want := range []string{ACRPassword, ACRMFA, ACRPhishingResistant, ACRAAL3} {
		if !ACRSatisfies(ACRAAL3, want) {
			t.Errorf("aal3 does not satisfy %s", want)
		}
	}
	for _, got := range []string{ACRPassword, ACRMFA, ACRPhishingResistant, "phrh", "urn:openid:eap:acr:phrh", ""} {
		if ACRSatisfies(got, ACRAAL3) {
			t.Errorf("%q satisfies aal3", got)
		}
	}
	if ACRSatisfies("phrh", ACRPassword) {
		t.Error("phrh satisfies password")
	}
}
