package config

import (
	"fmt"
	"strings"
)

// Console is the MailOS console's one OIDC client at the IAM (IAM ADR
// 0001 D2, MX2): the oidc_web client of the platform-owned MailOS Console
// application, for workspace members and platform accounts alike. A
// console token names exactly Resource as its audience and the client as
// azp; its context is its tid (a workspace) or none (the platform). The
// names are the ones `iam-init console --product mailos` prints, so the
// console and this API read the same two settings.
type Console struct {
	// ClientID is the console's one client (MAILOS_CONSOLE_CLIENT_ID).
	// Required in production and whenever ACS_ENDPOINT is set; unset, no
	// console token is accepted.
	ClientID string `yaml:"client_id" env:"MAILOS_CONSOLE_CLIENT_ID" env-default:""`
	// Resource is the MailOS API's one audience for console tokens
	// (MAILOS_CONSOLE_RESOURCE, DEC-08: a new identifier, mailos-console by
	// default). Never IAM_AUDIENCE, which stays the services' audience.
	Resource string `yaml:"resource" env:"MAILOS_CONSOLE_RESOURCE" env-default:"mailos-console"`
}

// oldConsoleAudiences are the two-client audiences a console token may no
// longer carry (ADR 0001 N10, DEC-25: no overlap with the old pairs).
var oldConsoleAudiences = []string{"mailos-platform", "mailos-tenant", "mailos-send"}

// removedSettings are the two-client settings this release drops. Each is
// refused when set, so a deployment never runs with a half-moved console:
// the old pairs are not accepted beside the new one (DEC-25).
var removedSettings = map[string]string{
	"IAM_CONSOLE_AUDIENCES": "MAILOS_CONSOLE_CLIENT_ID (the console's one client)",
	"PLATFORM_CLIENT_IDS":   "MAILOS_CONSOLE_CLIENT_ID (the console's one client)",
	"PLATFORM_AUTH_MAX_AGE": "the operation table (each platform operation's max_age)",
}

// refuseRemoved names the first removed setting that is still set.
func refuseRemoved(getenv func(string) string) error {
	for _, name := range []string{"IAM_CONSOLE_AUDIENCES", "PLATFORM_CLIENT_IDS", "PLATFORM_AUTH_MAX_AGE"} {
		if strings.TrimSpace(getenv(name)) != "" {
			return fmt.Errorf("%s was removed with the single console client; use %s", name, removedSettings[name])
		}
	}
	return nil
}

// Enabled reports whether console tokens are accepted at all.
func (c Console) Enabled() bool { return strings.TrimSpace(c.ClientID) != "" }

func (c Console) validate(required bool, iam IAM) error {
	id, res := strings.TrimSpace(c.ClientID), strings.TrimSpace(c.Resource)
	if id == "" {
		if required {
			return fmt.Errorf("MAILOS_CONSOLE_CLIENT_ID (the MailOS console's one OIDC client) is required in production and when ACS_ENDPOINT is set")
		}
		return nil
	}
	if strings.ContainsAny(id, ", \t") {
		return fmt.Errorf("MAILOS_CONSOLE_CLIENT_ID names one client, not a list")
	}
	if strings.EqualFold(id, strings.TrimSpace(iam.ServiceClientID)) {
		return fmt.Errorf("MAILOS_CONSOLE_CLIENT_ID may not be IAM_SERVICE_CLIENT_ID")
	}
	switch {
	case res == "":
		return fmt.Errorf("MAILOS_CONSOLE_RESOURCE (the console tokens' one audience) is required")
	case strings.ContainsAny(res, ", \t"):
		return fmt.Errorf("MAILOS_CONSOLE_RESOURCE names one audience, not a list")
	case res == strings.TrimSpace(iam.Audience):
		return fmt.Errorf("MAILOS_CONSOLE_RESOURCE may not be IAM_AUDIENCE (%s), the services' audience", res)
	}
	for _, old := range oldConsoleAudiences {
		if res == old {
			return fmt.Errorf("MAILOS_CONSOLE_RESOURCE must be a new identifier, not the two-client audience %s", old)
		}
	}
	return nil
}
