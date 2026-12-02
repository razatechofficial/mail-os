package config

import (
	"strings"
	"testing"
)

const testMasterKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" // 32 bytes

// productionEnv is a complete, valid production configuration.
func productionEnv() map[string]string {
	return map[string]string{
		"APP_ENV":                  "production",
		"CONFIG_DIR":               "testdata/none",
		"HTTP_TLS_CERT_FILE":       "/tls/tls.crt",
		"HTTP_TLS_KEY_FILE":        "/tls/tls.key",
		"GRPC_TLS_CERT_FILE":       "/tls/tls.crt",
		"GRPC_TLS_KEY_FILE":        "/tls/tls.key",
		"GRPC_TLS_CLIENT_AUTH":     "require",
		"GRPC_TLS_CLIENT_CA_FILE":  "/tls/ca.crt",
		"POSTGRES_SSL_MODE":        "verify-full",
		"POSTGRES_PASSWORD":        "from-vault",
		"REDIS_TLS":                "true",
		"IAM_ISSUER":               "https://iam.example.com",
		"IAM_SERVICE_CLIENT_ID":    "mailos-iam",
		"IAM_SERVICE_TENANT_ID":    "6f1c3c3e-6a38-4a8f-9a59-2b9d3b6a8a10",
		"KEY_MANAGER_MASTER_KEY":   testMasterKey,
		"AUDIT_DIGEST_SIGNING_KEY": testMasterKey,
		// Production decides the tenant plane in ACS.
		"ACS_ENDPOINT":                  "acs.internal:9443",
		"ACS_CLIENT_ID":                 "mailos-acs",
		"ACS_TOKEN_URL":                 "https://iam.example.com/oauth/token",
		"ACS_CERT_FILE":                 "/tls/acs.crt",
		"ACS_KEY_FILE":                  "/tls/acs.key",
		"MAILOS_CONSOLE_CLIENT_ID":      "0b8e7f4c-2d1a-4c3e-9f5b-6a7d8e9f0a1b",
		"MAILOS_CONSOLE_APPLICATION_ID": "c0a5f1e2-7d3b-4e8a-8c19-5b6a7d8e9f01",
	}
}

// localEnv is a local run's minimum.
func localEnv() map[string]string {
	return map[string]string{"APP_ENV": "local", "CONFIG_DIR": "testdata/none", "IAM_ISSUER": "http://127.0.0.1:8080",
		"KEY_MANAGER_MASTER_KEY": testMasterKey}
}

func load(t *testing.T, env map[string]string) (*Config, error) {
	t.Helper()
	for k, v := range env {
		t.Setenv(k, v)
	}
	return Load()
}

func TestLoadProduction(t *testing.T) {
	cfg, err := load(t, productionEnv())
	if err != nil {
		t.Fatalf("valid production config refused: %v", err)
	}
	if cfg.IAM.Audience != "mailos" || cfg.StepUp.MaxAge.Minutes() != 5 || cfg.Retention.MessageDays != 30 ||
		cfg.StepUp.TenantACR != "" || cfg.StepUp.TenantMaxAge != 0 {
		t.Fatalf("defaults: %+v %+v %+v", cfg.IAM, cfg.StepUp, cfg.Retention)
	}
	if cfg.FeatureFlags.PubSubIngest || cfg.FeatureFlags.AuditStream || cfg.FeatureFlags.RawHTMLBlocks {
		t.Fatal("feature flags must be off by default")
	}
}

// Every unsafe production setting is refused at startup.
func TestLoadRefusesUnsafeProduction(t *testing.T) {
	cases := []struct {
		name string
		set  map[string]string
		want string
	}{
		{"plaintext HTTP", map[string]string{"HTTP_TLS_CERT_FILE": "", "HTTP_TLS_KEY_FILE": ""}, "HTTP_TLS_CERT_FILE"},
		{"plaintext gRPC", map[string]string{"GRPC_TLS_CERT_FILE": "", "GRPC_TLS_KEY_FILE": "", "GRPC_TLS_CLIENT_AUTH": "none", "GRPC_TLS_CLIENT_CA_FILE": ""}, "GRPC_TLS_CERT_FILE"},
		{"mTLS without CA", map[string]string{"GRPC_TLS_CLIENT_CA_FILE": ""}, "mutual TLS"},
		{"database without TLS", map[string]string{"POSTGRES_SSL_MODE": "disable"}, "POSTGRES_SSL_MODE"},
		{"http issuer", map[string]string{"IAM_ISSUER": "http://iam.example.com"}, "https"},
		{"issuer with path", map[string]string{"IAM_ISSUER": "https://iam.example.com/realms/x"}, "no path"},
		{"loopback issuer", map[string]string{"IAM_ISSUER": "https://localhost"}, "loopback"},
		{"no master key", map[string]string{"KEY_MANAGER_MASTER_KEY": ""}, "KEY_MANAGER_MASTER_KEY"},
		{"short master key", map[string]string{"KEY_MANAGER_MASTER_KEY": "c2hvcnQ="}, "KEY_MANAGER_MASTER_KEY"},
		{"stale step-up", map[string]string{"STEP_UP_MAX_AGE": "15m"}, "STEP_UP_MAX_AGE"},
		{"unknown step-up acr", map[string]string{"STEP_UP_ACR": "phrh"}, "STEP_UP_ACR"},
		{"unknown tenant floor", map[string]string{"TENANT_ACR_FLOOR": "urn:iam:acr:gold"}, "TENANT_ACR_FLOOR"},
		{"floor above step-up", map[string]string{"TENANT_ACR_FLOOR": "urn:iam:acr:phishing-resistant"}, "TENANT_ACR_FLOOR"},
		{"tenant max_age of a minute", map[string]string{"TENANT_MAX_AGE": "1m"}, "TENANT_MAX_AGE"},
		{"wildcard topic grant", map[string]string{"IAM_SERVICE_TOPICS": "*"}, "topic pattern"},
		{"raw for IAM", map[string]string{"IAM_SERVICE_TOPICS": "iam.*,raw"}, "topic pattern"},
		{"no IAM client", map[string]string{"IAM_SERVICE_CLIENT_ID": "", "IAM_SERVICE_TENANT_ID": ""}, "IAM_SERVICE_CLIENT_ID"},
		{"IAM client without tenant", map[string]string{"IAM_SERVICE_TENANT_ID": ""}, "set together"},
		{"IAM tenant not a UUID", map[string]string{"IAM_SERVICE_TENANT_ID": "bank"}, "not a UUID"},
		{"idempotency for a month", map[string]string{"IDEMPOTENCY_KEY_TTL": "720h"}, "IDEMPOTENCY_KEY_TTL"},
		{"kafka plaintext", map[string]string{"FEATURE_PUBSUB_INGEST": "true", "KAFKA_BROKERS": "kafka:9093", "KAFKA_SASL_MECHANISM": "SCRAM-SHA-512", "KAFKA_SASL_USERNAME": "u", "KAFKA_SASL_PASSWORD": "p"}, "KAFKA_TLS_ENABLED"},
		{"kafka without SASL", map[string]string{"FEATURE_PUBSUB_INGEST": "true", "KAFKA_BROKERS": "kafka:9093", "KAFKA_TLS_ENABLED": "true"}, "KAFKA_SASL_MECHANISM"},
		{"smtp without TLS", map[string]string{"SMTP_ENABLED": "true", "SMTP_HOST": "relay", "SMTP_FROM_ADDR": "a@b.c", "SMTP_TLS_MODE": "none"}, "SMTP_TLS_MODE"},
		{"e2e hooks", map[string]string{"MAILOS_E2E_HOOKS": "true", "MAILOS_E2E_HOOKS_TOKEN": strings.Repeat("x", 40)}, "test-only"},
		{"redis without TLS", map[string]string{"REDIS_TLS": "false"}, "REDIS_TLS"},
		{"short audit retention", map[string]string{"AUDIT_RETENTION_DAYS": "90"}, "AUDIT_RETENTION_DAYS"},
		{"unsigned audit log", map[string]string{"AUDIT_DIGEST_SIGNING_KEY": ""}, "AUDIT_DIGEST_SIGNING_KEY"},
		{"message retention past 90 days", map[string]string{"MESSAGE_RETENTION_DAYS": "91"}, "MESSAGE_RETENTION_DAYS"},
		{"secret kept past 24 h", map[string]string{"MESSAGE_SECRET_TTL": "24h1m"}, "MESSAGE_SECRET_TTL"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := productionEnv()
			for k, v := range c.set {
				env[k] = v
			}
			_, err := load(t, env)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to mention %q", err, c.want)
			}
		})
	}
}

// Local and test runs may use plaintext, but never without the master key.
func TestLoadLocalAllowsPlaintext(t *testing.T) {
	_, err := load(t, map[string]string{
		"APP_ENV": "local", "CONFIG_DIR": "testdata/none",
		"IAM_ISSUER": "http://127.0.0.1:8080", "KEY_MANAGER_MASTER_KEY": testMasterKey,
	})
	if err != nil {
		t.Fatalf("local config refused: %v", err)
	}
	t.Setenv("KEY_MANAGER_MASTER_KEY", "")
	if _, err := Load(); err == nil {
		t.Fatal("local config without a master key accepted")
	}
}

func TestStagingIsNotPlaintext(t *testing.T) {
	_, err := load(t, map[string]string{
		"APP_ENV": "staging", "CONFIG_DIR": "testdata/none",
		"IAM_ISSUER": "https://iam.example.com", "KEY_MANAGER_MASTER_KEY": testMasterKey,
	})
	if err == nil || !strings.Contains(err.Error(), "HTTP_TLS_CERT_FILE") {
		t.Fatalf("staging without TLS: %v", err)
	}
}

// The system application defaults to IAM's topics.
func TestSystemApplicationDefaults(t *testing.T) {
	cfg, err := load(t, productionEnv())
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.IAM.ServiceTopics) != 1 || cfg.IAM.ServiceTopics[0] != "iam.*" || cfg.Idempotency.TTL.Hours() != 24 {
		t.Fatalf("%+v %+v", cfg.IAM, cfg.Idempotency)
	}
}

// ACS and the Console application are required in production (the
// tenant plane is decided there) and optional locally (the platform API
// and console users then answer 503); configured, ACS needs MailOS's
// client certificate and an https token endpoint, and plaintext only
// where the deployment allows it.
func TestACS(t *testing.T) {
	acs := map[string]string{}
	with := func(base map[string]string, set map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range set {
			out[k] = v
		}
		return out
	}
	cfg, err := load(t, localEnv())
	if err != nil || cfg.ACS.Enabled() || cfg.ACS.TenantPlane() {
		t.Fatalf("ACS is optional locally: %v %+v", err, cfg.ACS)
	}
	cfg, err = load(t, with(productionEnv(), acs))
	if err != nil || !cfg.ACS.Enabled() || !cfg.ACS.TenantPlane() || cfg.ACS.Timeout.Seconds() != 3 || cfg.ACS.Insecure {
		t.Fatalf("configured ACS: %v %+v", err, cfg.ACS)
	}
	for name, c := range map[string]struct {
		set  map[string]string
		want string
	}{
		"endpoint without port":  {map[string]string{"ACS_ENDPOINT": "acs.internal"}, "host:port"},
		"no client":              {map[string]string{"ACS_CLIENT_ID": ""}, "ACS_CLIENT_ID"},
		"no token endpoint":      {map[string]string{"ACS_TOKEN_URL": ""}, "ACS_TOKEN_URL"},
		"plaintext token":        {map[string]string{"ACS_TOKEN_URL": "http://iam.example.com/oauth/token"}, "https"},
		"no client certificate":  {map[string]string{"ACS_KEY_FILE": ""}, "ACS_CERT_FILE"},
		"insecure in production": {map[string]string{"ACS_INSECURE": "true"}, "ACS_INSECURE"},
		"timeout":                {map[string]string{"ACS_TIMEOUT": "1m"}, "ACS_TIMEOUT"},
		"no ACS in production":   {map[string]string{"ACS_ENDPOINT": ""}, "MAILOS_CONSOLE_APPLICATION_ID"},
		"no Console application": {map[string]string{"MAILOS_CONSOLE_APPLICATION_ID": ""}, "MAILOS_CONSOLE_APPLICATION_ID"},
		"Console app not a UUID": {map[string]string{"MAILOS_CONSOLE_APPLICATION_ID": "mailos-console"}, "UUID"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := load(t, with(with(productionEnv(), acs), c.set))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
	t.Run("insecure locally", func(t *testing.T) {
		_, err := load(t, with(localEnv(), map[string]string{"ACS_ENDPOINT": "127.0.0.1:9090", "ACS_CLIENT_ID": "mailos-acs",
			"ACS_TOKEN_URL": "http://127.0.0.1:8080/oauth/token", "ACS_INSECURE": "true", "MAILOS_CONSOLE_CLIENT_ID": "mailos-console-client"}))
		if err != nil {
			t.Fatal(err)
		}
	})
}

// The console's one client (IAM ADR 0001 D2, MX2): one client ID and one
// audience, required in production and with the platform API on
// (ACS_ENDPOINT); never a list, never the services' audience or an old
// two-client audience; the two-client settings are refused when set.
func TestConsole(t *testing.T) {
	acs := map[string]string{"ACS_ENDPOINT": "acs.internal:9443", "ACS_CLIENT_ID": "mailos-acs",
		"ACS_TOKEN_URL": "https://iam.example.com/oauth/token", "ACS_CERT_FILE": "/tls/acs.crt", "ACS_KEY_FILE": "/tls/acs.key"}
	env := func(sets ...map[string]string) map[string]string {
		out := productionEnv()
		for _, set := range sets {
			for k, v := range set {
				out[k] = v
			}
		}
		return out
	}
	cfg, err := load(t, env(acs))
	if err != nil || !cfg.Console.Enabled() || cfg.Console.ClientID != "0b8e7f4c-2d1a-4c3e-9f5b-6a7d8e9f0a1b" ||
		cfg.Console.Resource != "mailos-console" {
		t.Fatalf("defaults: %v %+v", err, cfg.Console)
	}
	cfg, err = load(t, env(acs, map[string]string{"MAILOS_CONSOLE_RESOURCE": "https://mailos.example.com/console"}))
	if err != nil || cfg.Console.Resource != "https://mailos.example.com/console" {
		t.Fatalf("custom resource: %v %+v", err, cfg.Console)
	}
	local := localEnv()
	local["MAILOS_CONSOLE_CLIENT_ID"], local["ACS_ENDPOINT"], local["MAILOS_CONSOLE_APPLICATION_ID"] = "", "", ""
	if cfg, err = load(t, local); err != nil || cfg.Console.Enabled() {
		t.Fatalf("locally without a console no console token is accepted: %v %+v", err, cfg)
	}
	for name, c := range map[string]struct {
		set  map[string]string
		want string
	}{
		"no client in production": {map[string]string{"MAILOS_CONSOLE_CLIENT_ID": ""}, "MAILOS_CONSOLE_CLIENT_ID"},
		"a list of clients":       {map[string]string{"MAILOS_CONSOLE_CLIENT_ID": "c1,c2"}, "one client"},
		"the IAM's client":        {map[string]string{"MAILOS_CONSOLE_CLIENT_ID": "mailos-iam"}, "IAM_SERVICE_CLIENT_ID"},
		"no resource":             {map[string]string{"MAILOS_CONSOLE_RESOURCE": " "}, "MAILOS_CONSOLE_RESOURCE"},
		"a list of audiences":     {map[string]string{"MAILOS_CONSOLE_RESOURCE": "mailos-console mailos"}, "one audience"},
		"the services' audience":  {map[string]string{"MAILOS_CONSOLE_RESOURCE": "mailos"}, "IAM_AUDIENCE"},
		"the old platform aud":    {map[string]string{"MAILOS_CONSOLE_RESOURCE": "mailos-platform"}, "new identifier"},
		"the old tenant aud":      {map[string]string{"MAILOS_CONSOLE_RESOURCE": "mailos-tenant"}, "new identifier"},
		"old console audiences":   {map[string]string{"IAM_CONSOLE_AUDIENCES": "console-1"}, "IAM_CONSOLE_AUDIENCES was removed"},
		"old platform clients":    {map[string]string{"PLATFORM_CLIENT_IDS": "pc-1"}, "PLATFORM_CLIENT_IDS was removed"},
		"old platform max age":    {map[string]string{"PLATFORM_AUTH_MAX_AGE": "4h"}, "PLATFORM_AUTH_MAX_AGE was removed"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := load(t, env(acs, c.set))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
	t.Run("required with ACS outside production", func(t *testing.T) {
		set := map[string]string{}
		for k, v := range local {
			set[k] = v
		}
		for k, v := range map[string]string{"ACS_ENDPOINT": "127.0.0.1:9090", "ACS_CLIENT_ID": "mailos-acs",
			"ACS_TOKEN_URL": "http://127.0.0.1:8080/oauth/token", "ACS_INSECURE": "true"} {
			set[k] = v
		}
		if _, err := load(t, set); err == nil || !strings.Contains(err.Error(), "MAILOS_CONSOLE_CLIENT_ID") {
			t.Fatalf("err = %v", err)
		}
	})
}
