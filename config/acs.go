package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

// ACS is the central authorization service (MailOS ADR 0001 §3.4; IAM ADR
// 0001 2b): MailOS checks every platform API request there, writes the
// platform role activations the IAM attests, and decides every console
// user's tenant request there (mailos/workspace, module v2) and writes
// the workspace roles. With no endpoint, or no ConsoleApplicationID, the
// platform API and every console user's tenant request answer 503:
// nothing falls back to roles in tokens. Production refuses to start
// without both.
//
// MailOS reaches ACS's app gateway over gRPC with its own client
// certificate and an access token for api://acs the IAM issues to that
// certificate (client credentials, tls_client_auth).
type ACS struct {
	// Endpoint is the app gateway (host:port); ServerName its certificate
	// name when it is not the endpoint's host.
	Endpoint   string `yaml:"endpoint" env:"ACS_ENDPOINT" env-default:""`
	ServerName string `yaml:"server_name" env:"ACS_SERVER_NAME" env-default:""`
	// CAFile verifies ACS's and the IAM token endpoint's certificates
	// (system roots when empty).
	CAFile string `yaml:"ca_file" env:"ACS_CA_FILE" env-default:""`
	// CertFile and KeyFile are MailOS's client certificate at ACS and at
	// the IAM's token endpoint.
	CertFile string `yaml:"cert_file" env:"ACS_CERT_FILE" env-default:""`
	KeyFile  string `yaml:"key_file" env:"ACS_KEY_FILE" env-default:""`
	// TokenURL is the IAM's token endpoint; ClientID MailOS's OAuth client
	// registered for ACS.
	TokenURL string `yaml:"token_url" env:"ACS_TOKEN_URL" env-default:""`
	ClientID string `yaml:"client_id" env:"ACS_CLIENT_ID" env-default:""`
	// Insecure dials ACS in plaintext without a client certificate: local,
	// test and e2e only.
	Insecure bool `yaml:"insecure" env:"ACS_INSECURE" env-default:"false"`
	// Timeout bounds each ACS call.
	Timeout time.Duration `yaml:"timeout" env:"ACS_TIMEOUT" env-default:"3s"`
	// ConsoleApplicationID is the MailOS Console application's UUID in the
	// IAM (platform-owned, B-1): the IAM's enablement of MailOS for a
	// workspace is product_enablement:<tenant>_<it>, which MailOS links to
	// mailos/workspace:<tenant>. MailOS's ACS home tenant (DEC-27, not
	// decided) is not configured here: every tenant-plane call names the
	// token's workspace, and a workspace MailOS is not bound or enabled in
	// is 404.
	ConsoleApplicationID string `yaml:"console_application_id" env:"MAILOS_CONSOLE_APPLICATION_ID" env-default:""`
}

// TenantPlane reports whether console users' tenant requests can be
// decided (an endpoint and the Console application).
func (a ACS) TenantPlane() bool {
	return a.Enabled() && strings.TrimSpace(a.ConsoleApplicationID) != ""
}

// Enabled reports whether ACS is configured.
func (a ACS) Enabled() bool { return strings.TrimSpace(a.Endpoint) != "" }

func (a ACS) validate(plaintext, production bool) error {
	if production && !a.TenantPlane() {
		return fmt.Errorf("ACS_ENDPOINT and MAILOS_CONSOLE_APPLICATION_ID are required in production: the tenant plane is decided in ACS")
	}
	if id := strings.TrimSpace(a.ConsoleApplicationID); id != "" && uuid.Validate(id) != nil {
		return fmt.Errorf("MAILOS_CONSOLE_APPLICATION_ID must be the Console application's UUID")
	}
	if !a.Enabled() {
		return nil
	}
	if _, _, err := net.SplitHostPort(a.Endpoint); err != nil {
		return fmt.Errorf("ACS_ENDPOINT must be host:port: %v", err)
	}
	if strings.TrimSpace(a.ClientID) == "" {
		return fmt.Errorf("ACS_CLIENT_ID is required when ACS_ENDPOINT is set")
	}
	u, err := url.Parse(a.TokenURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("ACS_TOKEN_URL must be the IAM's token endpoint (an absolute URL) when ACS_ENDPOINT is set")
	}
	if a.Timeout < 100*time.Millisecond || a.Timeout > 30*time.Second {
		return fmt.Errorf("ACS_TIMEOUT must be between 100ms and 30s")
	}
	if a.Insecure {
		if !plaintext {
			return fmt.Errorf("ACS_INSECURE is refused outside local and test")
		}
		return nil
	}
	if u.Scheme != "https" {
		return fmt.Errorf("ACS_TOKEN_URL must be https unless ACS_INSECURE")
	}
	if a.CertFile == "" || a.KeyFile == "" {
		return fmt.Errorf("ACS_CERT_FILE and ACS_KEY_FILE (MailOS's client certificate) are required when ACS_ENDPOINT is set")
	}
	return nil
}
