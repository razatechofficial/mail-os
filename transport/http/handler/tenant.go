package handler

import (
	"time"

	"github.com/gin-gonic/gin"

	"github.com/razatechofficial/mail-os/application/tenant"
	"github.com/razatechofficial/mail-os/domain/access"
	domaintenant "github.com/razatechofficial/mail-os/domain/tenant"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
	apperrors "github.com/razatechofficial/mail-os/pkg/errors"
	"github.com/razatechofficial/mail-os/pkg/pagination"
	"github.com/razatechofficial/mail-os/transport/http/middleware"
	"github.com/razatechofficial/mail-os/transport/http/response"
)

// TenantHandler serves the caller's identity, the tenant record and its
// security settings. The deployment's encryption keys are not a tenant's:
// no tenant role, the operator tenant's included, reaches them here (ADR
// 0001 §3.9); scheduled data-key rotation keeps running in the worker, and
// manual rotation returns on the platform API with two custodians.
type TenantHandler struct {
	tenants *tenant.Service
	repo    tenant.Repository
	// guard answers /me's capabilities from ACS; set by Mount.
	guard middleware.Guard
}

// NewTenantHandler builds the handler.
func NewTenantHandler(tenants *tenant.Service, repo tenant.Repository) *TenantHandler {
	return &TenantHandler{tenants: tenants, repo: repo}
}

// Mount registers the routes.
func (h *TenantHandler) Mount(api *gin.RouterGroup, g middleware.Guard) {
	h.guard = g
	// Any role, or the workspace's administrators who assign them
	// (manage_roles) without holding one.
	api.GET("/me", g.RequireAny(access.PermTemplatesRead, access.PermRolesManage), h.Me)
	api.GET("/organizations", g.Require(access.PermSettingsRead), h.ListOrganizations)
	api.GET("/organizations/:id", g.Require(access.PermSettingsRead), h.GetOrganization)
	api.GET("/tenant/settings", g.Require(access.PermSettingsRead), h.GetSettings)
	api.PUT("/tenant/settings", g.Require(access.PermSettingsManage), h.UpdateSettings)
}

type meView struct {
	Subject  string `json:"sub"`
	TenantID string `json:"tenant_id"`
	OrgID    string `json:"org_id"`
	// Capabilities are the caller's mailos/workspace permissions in ACS
	// now (DEC-23): the console shows what they allow and never enforces.
	Capabilities []workspacerole.Permission `json:"capabilities"`
	// Relations are the workspace roles those capabilities amount to, for
	// display.
	Relations []workspacerole.Role `json:"relations"`
	ACR       string               `json:"acr"`
	AuthTime  time.Time            `json:"auth_time"`
}

// Me is GET /me: who the token names and what ACS lets them do in the
// workspace, so the console reflects the matrix the server enforces.
func (h *TenantHandler) Me(c *gin.Context) {
	p := middleware.PrincipalFrom(c)
	caps, err := h.guard.Capabilities(c)
	if err != nil {
		h.guard.RefuseACS(c, err)
		return
	}
	if caps == nil {
		caps = []workspacerole.Permission{}
	}
	rel := workspacerole.RolesWithin(caps)
	if rel == nil {
		rel = []workspacerole.Role{}
	}
	response.OK(c, meView{Subject: p.Subject, TenantID: p.TenantID, OrgID: p.OrgID, Capabilities: caps, Relations: rel,
		ACR: p.ACR, AuthTime: p.AuthTime})
}

type organizationView struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Slug      string         `json:"slug"`
	IsActive  bool           `json:"is_active"`
	Settings  map[string]any `json:"settings"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}

func (h *TenantHandler) organization(c *gin.Context) (organizationView, error) {
	p := middleware.PrincipalFrom(c)
	t, err := h.repo.Get(c.Request.Context(), p.TenantID)
	if err != nil {
		return organizationView{}, err
	}
	s, err := h.tenants.Settings(c.Request.Context(), p.TenantID)
	if err != nil {
		return organizationView{}, err
	}
	return organizationView{ID: t.ID, Name: t.Name, Slug: t.ID, IsActive: t.Active, CreatedAt: t.CreatedAt, UpdatedAt: s.UpdatedAt,
		Settings: map[string]any{"four_eyes_publish": s.FourEyesPublish, "four_eyes_roles": s.FourEyesRoles,
			"message_retention_days": s.MessageRetentionDays}}, nil
}

// ListOrganizations is GET /organizations: the caller's own tenant only.
// Tenants come from IAM, so there is no create or delete.
func (h *TenantHandler) ListOrganizations(c *gin.Context) {
	o, err := h.organization(c)
	if err != nil {
		response.FromError(c, err)
		return
	}
	pg := page(c)
	response.List(c, []organizationView{o}, pagination.NewMeta(pg, 1))
}

// GetOrganization is GET /organizations/:id; another tenant is 404.
func (h *TenantHandler) GetOrganization(c *gin.Context) {
	if c.Param("id") != middleware.PrincipalFrom(c).TenantID {
		response.FromError(c, apperrors.NotFound("organization not found"))
		return
	}
	o, err := h.organization(c)
	if err != nil {
		response.FromError(c, err)
		return
	}
	response.OK(c, o)
}

// GetSettings is GET /tenant/settings.
func (h *TenantHandler) GetSettings(c *gin.Context) {
	s, err := h.tenants.Settings(c.Request.Context(), middleware.PrincipalFrom(c).TenantID)
	if err != nil {
		response.FromError(c, err)
		return
	}
	response.OK(c, s)
}

type settingsInput struct {
	FourEyesPublish bool `json:"four_eyes_publish"`
	// FourEyesRoles: omitted keeps the current value.
	FourEyesRoles        *bool `json:"four_eyes_roles"`
	MessageRetentionDays *int  `json:"message_retention_days"`
}

// UpdateSettings is PUT /tenant/settings (mailos_admin, step-up).
func (h *TenantHandler) UpdateSettings(c *gin.Context) {
	var in settingsInput
	if !bind(c, &in) {
		return
	}
	p := middleware.PrincipalFrom(c)
	next := domaintenant.Settings{TenantID: p.TenantID, FourEyesPublish: in.FourEyesPublish, MessageRetentionDays: in.MessageRetentionDays}
	if in.FourEyesRoles != nil {
		next.FourEyesRoles = *in.FourEyesRoles
	} else {
		cur, err := h.tenants.Settings(c.Request.Context(), p.TenantID)
		if err != nil {
			response.FromError(c, err)
			return
		}
		next.FourEyesRoles = cur.FourEyesRoles
	}
	s, err := h.tenants.UpdateSettings(c.Request.Context(), next, p.Actor())
	if err != nil {
		response.FromError(c, err)
		return
	}
	response.OK(c, s)
}
