// Package container is the composition root: it builds the infrastructure,
// the use cases and the transport handlers by constructor injection. It is
// wiring only; nothing here decides behaviour.
package container

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/hibiken/asynq"
	grpclib "google.golang.org/grpc"

	"github.com/razatechofficial/mail-os/application/applications"
	"github.com/razatechofficial/mail-os/application/auditlog"
	"github.com/razatechofficial/mail-os/application/campaign"
	"github.com/razatechofficial/mail-os/application/inbound"
	appkm "github.com/razatechofficial/mail-os/application/keymanager"
	appmessage "github.com/razatechofficial/mail-os/application/message"
	appsendingdomain "github.com/razatechofficial/mail-os/application/sendingdomain"
	"github.com/razatechofficial/mail-os/application/smtpcred"
	apptemplate "github.com/razatechofficial/mail-os/application/template"
	"github.com/razatechofficial/mail-os/application/tenant"
	"github.com/razatechofficial/mail-os/application/workspaceroles"
	"github.com/razatechofficial/mail-os/config"
	"github.com/razatechofficial/mail-os/domain/access"
	domainapp "github.com/razatechofficial/mail-os/domain/application"
	"github.com/razatechofficial/mail-os/domain/message"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
	"github.com/razatechofficial/mail-os/infrastructure/audit"
	"github.com/razatechofficial/mail-os/infrastructure/cache/redis"
	"github.com/razatechofficial/mail-os/infrastructure/dnscheck"
	"github.com/razatechofficial/mail-os/infrastructure/dpop"
	"github.com/razatechofficial/mail-os/infrastructure/jwt"
	"github.com/razatechofficial/mail-os/infrastructure/kafka"
	infrakm "github.com/razatechofficial/mail-os/infrastructure/keymanager"
	"github.com/razatechofficial/mail-os/infrastructure/mailer"
	"github.com/razatechofficial/mail-os/infrastructure/persistence/postgres"
	"github.com/razatechofficial/mail-os/infrastructure/worker"
	"github.com/razatechofficial/mail-os/internal/bootstrap"
	"github.com/razatechofficial/mail-os/pkg/logger"
	"github.com/razatechofficial/mail-os/pkg/tlsconfig"
	grpctransport "github.com/razatechofficial/mail-os/transport/grpc"
	grpchandler "github.com/razatechofficial/mail-os/transport/grpc/handler"
	transporthttp "github.com/razatechofficial/mail-os/transport/http"
	"github.com/razatechofficial/mail-os/transport/http/handler"
	"github.com/razatechofficial/mail-os/transport/http/middleware"
)

// Container holds everything the server and the worker run.
type Container struct {
	Cfg      *config.Config
	DB       *postgres.Pool
	Redis    *redis.Client
	RedisOpt asynq.RedisClientOpt
	Enqueuer *worker.Enqueuer

	AuditRepo *postgres.AuditRepository
	Audit     *audit.Writer
	Keys      *appkm.Service
	Verifier  *jwt.Verifier
	Tenants   *tenant.Service
	// Apps is the application registry: every service and browser caller
	// is one of its applications. The messaging builder sets it.
	Apps       *applications.Service
	TenantRepo *postgres.TenantRepository
	// Templates resolves published template versions for sends.
	Templates *apptemplate.Service

	Auth     *middleware.Auth
	Guard    middleware.Guard
	GRPCAuth *grpctransport.Auth
	// ACS is the one ACS client (platform and tenant planes; nil without
	// ACS_ENDPOINT); Workspace is the tenant plane on it (nil without the
	// Console application too): without it console users answer 503.
	ACS       *acs.Client
	Workspace *acs.Workspace
	// PlatformAuth and PlatformGuard protect the platform API
	// (platform.go); PlatformRoutes are its route sets.
	PlatformAuth   *middleware.PlatformAuth
	PlatformGuard  middleware.PlatformGuard
	PlatformRoutes []transporthttp.PlatformRoutes
	// iamHTTP reaches the IAM (discovery, JWKS, approval keys).
	iamHTTP *http.Client

	// Platform is the default sender (the platform relay, or the e2e sink).
	Platform mailer.Sender
	// E2ESink and E2EZone stand in for SMTP and DNS when the test-only
	// hooks are on.
	E2ESink *mailer.E2ESink
	E2EZone *dnscheck.E2EZone
	// AuditStream publishes the audit outbox (FEATURE_AUDIT_STREAM).
	AuditStream *kafka.Producer
	// CampaignSender hands campaign messages to the messaging slice. Its
	// builder sets it before buildMarketing runs; nil leaves campaign
	// launch answering 503.
	CampaignSender campaign.CampaignSender

	// EventDispatcher turns accepted events into messages; the messaging
	// builder sets it before buildEvents. Inbound is the event use case
	// behind POST /events, GRPCEvents (MailService.DispatchEvent delegates
	// to it) and the Kafka consumer.
	EventDispatcher inbound.Dispatcher
	Inbound         *inbound.Service
	GRPCEvents      *grpchandler.EventHandler

	// Messaging (messaging.go). Messages is what other slices send with
	// (SendTemplated, SendTest); SendingDomains answers VerifiedFrom.
	Messages       *appmessage.Service
	SendingDomains *appsendingdomain.Service
	// SMTPCredentials are applications' SMTP usernames (smtp.go).
	SMTPCredentials *smtpcred.Service

	// Routes are the REST route sets; GRPCServices register on the gRPC
	// server; Tasks register worker handlers and schedules; Consumers run
	// in the server process (FEATURE_PUBSUB_INGEST).
	Routes []transporthttp.Routes
	// PublicRoutes are served without IAM authentication: provider event
	// webhooks and the one-click unsubscribe link guard themselves.
	PublicRoutes []transporthttp.PublicRoutes
	GRPCServices []func(*grpclib.Server)
	Tasks        []func(*worker.Server) error
	Consumers    []func(ctx context.Context) error
	closers      []func()
}

// New builds the container.
func New(ctx context.Context, cfg *config.Config) (*Container, error) {
	c := &Container{Cfg: cfg}
	if err := c.buildInfrastructure(ctx); err != nil {
		c.Close()
		return nil, err
	}
	for _, build := range []func(context.Context) error{
		c.buildCore,
		c.buildAuditIntegrity,
		c.buildTemplates,
		c.buildMessaging,
		c.buildEvents,
		c.buildMarketing,
		c.buildSMTP,
		c.buildPlatform,
	} {
		if err := build(ctx); err != nil {
			c.Close()
			return nil, err
		}
	}
	// The probes run after every feature registered its own.
	if err := bootstrap.CheckSchema(ctx, c.DB); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (c *Container) buildInfrastructure(ctx context.Context) error {
	cfg := c.Cfg
	db, err := postgres.NewConnection(ctx, cfg)
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	c.DB = db
	c.closers = append(c.closers, db.Close)

	rdb, err := redis.NewClient(cfg.Redis)
	if err != nil {
		return fmt.Errorf("redis: %w", err)
	}
	c.Redis = rdb
	c.closers = append(c.closers, func() { _ = rdb.Close() })
	if c.RedisOpt, err = worker.RedisOpt(cfg.Redis); err != nil {
		return err
	}
	c.Enqueuer = worker.NewEnqueuer(c.RedisOpt)
	c.closers = append(c.closers, func() { _ = c.Enqueuer.Close() })

	c.AuditRepo = postgres.NewAuditRepository(db)
	c.Audit = audit.NewWriter(c.AuditRepo, cfg.FeatureFlags.AuditStream)
	if cfg.FeatureFlags.AuditStream {
		if c.AuditStream, err = kafka.NewProducer(cfg.Kafka); err != nil {
			return fmt.Errorf("audit stream: %w", err)
		}
		c.closers = append(c.closers, c.AuditStream.Close)
	}

	keks, closeKEKs, err := infrakm.Open(ctx, cfg.KeyManager)
	if err != nil {
		return fmt.Errorf("key manager: %w", err)
	}
	c.closers = append(c.closers, closeKEKs)
	c.Keys = appkm.New(keks, postgres.NewEncryptionKeyRepository(db), c.Audit, appkm.Config{
		RotationPeriod: cfg.KeyManager.EncryptionRotationPeriod, ReencryptBatch: cfg.KeyManager.ReencryptBatch,
	})

	httpClient := &http.Client{Timeout: 5 * time.Second}
	if cfg.IAM.CAFile != "" {
		tc, err := tlsconfig.NewClient(tlsconfig.Client{CAFile: cfg.IAM.CAFile})
		if err != nil {
			return fmt.Errorf("IAM_CA_FILE: %w", err)
		}
		httpClient.Transport = &http.Transport{TLSClientConfig: tc}
	}
	c.iamHTTP = httpClient
	// The console's one client and audience (IAM ADR 0001 D2, D12 step 1);
	// services keep IAM_AUDIENCE.
	c.Verifier = jwt.NewVerifier(jwt.Config{Issuer: cfg.IAM.Issuer, Audience: cfg.IAM.Audience,
		ConsoleAudience: cfg.Console.Resource, ConsoleClientID: cfg.Console.ClientID,
		CacheTTL: cfg.IAM.JWKSCacheTTL, ClockSkew: cfg.IAM.ClockSkew, HTTPClient: httpClient})

	if cfg.E2EHooks.Enabled {
		c.E2ESink = mailer.NewE2ESink(rdb.Client, message.Address{Name: cfg.SMTP.FromName, Email: cfg.SMTP.FromAddr})
		c.E2EZone = dnscheck.NewE2EZone(rdb.Client)
		c.Platform = c.E2ESink
	} else {
		relay, err := mailer.NewPlatformSMTP(cfg.SMTP, cfg.App.AllowsPlaintext(), mailer.Options{AllowPlaintext: cfg.App.AllowsPlaintext()})
		if err != nil {
			return fmt.Errorf("platform smtp: %w", err)
		}
		if relay != nil {
			c.Platform = relay
		}
	}
	return nil
}

// buildCore wires tenants, authentication, the audit log and the key
// manager's routes and schedule.
func (c *Container) buildCore(ctx context.Context) error {
	cfg := c.Cfg
	if err := c.Keys.Bootstrap(ctx); err != nil {
		return fmt.Errorf("key manager: %w", err)
	}
	c.TenantRepo = postgres.NewTenantRepository(c.DB)
	c.Tenants = tenant.NewService(c.TenantRepo, c.Audit, time.Minute)
	c.Auth = &middleware.Auth{
		Verifier: c.Verifier, DPoP: dpop.NewVerifier(c.Redis, time.Minute), Tenants: c.Tenants, Audit: c.Audit,
		TrustForwarded: len(cfg.HTTP.TrustedProxies) > 0,
	}
	ops, err := access.NewOperations(access.TenantAssurance{Floor: cfg.StepUp.TenantACR, SessionMaxAge: cfg.StepUp.TenantMaxAge,
		SensitiveACR: cfg.StepUp.ACR, SensitiveMaxAge: cfg.StepUp.MaxAge})
	if err != nil {
		return fmt.Errorf("operation table: %w", err)
	}
	if err := c.buildACS(); err != nil {
		return err
	}
	c.Guard = middleware.Guard{Operations: ops, Tenants: c.Tenants, Audit: c.Audit}
	if c.Workspace != nil {
		c.Guard.Workspace = c.Workspace
	}
	c.GRPCAuth = &grpctransport.Auth{Verifier: c.Verifier}

	c.Routes = append(c.Routes,
		handler.NewTenantHandler(c.Tenants, c.TenantRepo),
		handler.NewWorkspaceRolesHandler(workspaceroles.NewService(c.roleStore(), postgres.NewWorkspaceRoleRequestRepository(c.DB),
			c.Tenants, c.Audit)),
		handler.NewAuditLogHandler(auditlog.NewService(c.AuditRepo, c.Audit)),
	)
	c.Tasks = append(c.Tasks, func(s *worker.Server) error {
		s.HandleFunc(worker.TypeKeyManagerTick, worker.KeyManagerTick(c.Keys))
		s.HandleFunc(worker.TypeAuditRetention, worker.AuditRetention(c.AuditRepo, cfg.Audit.RetentionDays))
		if err := s.Every("@every 1m", worker.TypeKeyManagerTick, 50*time.Second); err != nil {
			return err
		}
		if err := s.Every("@every 1h", worker.TypeAuditRetention, 50*time.Minute); err != nil {
			return err
		}
		if c.AuditStream != nil {
			s.HandleFunc(worker.TypeAuditOutboxRelay, worker.AuditOutboxRelay(c.AuditRepo, c.AuditStream, cfg.Audit.StreamTopic))
			return s.Every("@every 5s", worker.TypeAuditOutboxRelay, 4*time.Second)
		}
		return nil
	})
	return nil
}

// buildACS dials ACS once for both planes. The tenant plane needs the
// Console application too (product_enablement:<tenant>_<it>); without
// either, console users answer 503 and nothing falls back to roles.
func (c *Container) buildACS() error {
	cfg := c.Cfg
	if !cfg.ACS.Enabled() {
		logger.Warn("ACS_ENDPOINT is not set: the platform API and console users' tenant requests answer 503")
		return nil
	}
	client, err := acs.Dial(acs.Config{Endpoint: cfg.ACS.Endpoint, ServerName: cfg.ACS.ServerName, CAFile: cfg.ACS.CAFile,
		CertFile: cfg.ACS.CertFile, KeyFile: cfg.ACS.KeyFile, TokenURL: cfg.ACS.TokenURL, ClientID: cfg.ACS.ClientID,
		Insecure: cfg.ACS.Insecure, Timeout: cfg.ACS.Timeout})
	if err != nil {
		return fmt.Errorf("acs: %w", err)
	}
	c.closers = append(c.closers, func() { _ = client.Close() })
	c.ACS = client
	if !cfg.ACS.TenantPlane() {
		logger.Warn("MAILOS_CONSOLE_APPLICATION_ID is not set: console users' tenant requests answer 503")
		return nil
	}
	c.Workspace = &acs.Workspace{Client: client, Product: strings.ToLower(strings.TrimSpace(cfg.ACS.ConsoleApplicationID)),
		Tokens: redis.ZedTokens{C: c.Redis}}
	return nil
}

// roleStore is the tenant plane the role-assignment API writes to. Without
// it every call answers 503 (the guard refuses console users first).
func (c *Container) roleStore() workspaceroles.Store {
	if c.Workspace == nil {
		return noTenantPlane{}
	}
	return c.Workspace
}

// noTenantPlane is ACS not configured: nothing is read or written.
type noTenantPlane struct{}

func (noTenantPlane) Holdings(context.Context, string) ([]acs.RoleHolding, error) {
	return nil, acs.ErrUnavailable
}

func (noTenantPlane) WriteRoles(context.Context, string, []acs.RoleHolding, []acs.RoleHolding, string) (string, error) {
	return "", acs.ErrUnavailable
}

func (noTenantPlane) DecideEach(context.Context, string, string, []workspacerole.Permission) ([]bool, error) {
	return nil, acs.ErrUnavailable
}

// Ready checks Postgres and Redis.
func (c *Container) Ready(ctx context.Context) error {
	if err := c.DB.Health(ctx); err != nil {
		return err
	}
	return c.Redis.Health(ctx)
}

// Close releases everything, last opened first.
func (c *Container) Close() {
	for i := len(c.closers) - 1; i >= 0; i-- {
		c.closers[i]()
	}
	c.closers = nil
}

// buildApplications wires the application registry once the sending
// domains exist (it checks senders against them), gives it to the HTTP and
// gRPC authentication, and seeds IAM's own client as the system
// application from configuration (idempotent; safe on every replica).
func (c *Container) buildApplications(ctx context.Context, domains applications.Domains) error {
	cfg := c.Cfg
	// The console's client is never an application (MX6, AT-68): a tenant
	// registering it would turn console users into its browser users.
	var reserved []string
	if cfg.Console.Enabled() {
		reserved = []string{cfg.Console.ClientID}
	}
	c.Apps = applications.NewService(postgres.NewApplicationRepository(c.DB), domains, c.Redis, c.Tenants, c.Audit,
		applications.Config{AllowPlaintext: cfg.App.AllowsPlaintext(), ReservedClients: reserved})
	c.Auth.Apps = c.Apps
	c.GRPCAuth.Apps = c.Apps
	c.Routes = append(c.Routes, handler.NewApplicationHandler(c.Apps))
	if cfg.IAM.ServiceClientID == "" {
		return nil
	}
	a, err := c.Apps.SeedSystem(audit.WithTenant(ctx, cfg.IAM.ServiceTenantID), applications.SystemSpec{ClientID: cfg.IAM.ServiceClientID, TenantID: cfg.IAM.ServiceTenantID,
		Name: "IAM", Topics: cfg.IAM.ServiceTopics})
	if err != nil {
		return fmt.Errorf("system application: %w", err)
	}
	if a.Status != domainapp.StatusActive {
		logger.Warn("the system application is suspended: IAM's mail is refused", logger.String("client_id", a.ClientID))
	}
	return nil
}
