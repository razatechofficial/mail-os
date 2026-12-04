package handler

import (
	"github.com/gin-gonic/gin"

	"github.com/razatechofficial/mail-os/application/workspaceroles"
	"github.com/razatechofficial/mail-os/domain/access"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/transport/http/middleware"
	"github.com/razatechofficial/mail-os/transport/http/response"
)

// WorkspaceRolesHandler is the role-assignment API (IAM ADR 0001 2b, MP7):
// who holds which MailOS role in the caller's workspace (the token's tid,
// never a path value). Reading needs roles_view (MailOS administrators) or
// manage_roles (the workspace's owners and administrators); changing needs
// manage_roles and a second factor within 5 minutes (tenant-sensitive:
// RFC 9470 401 otherwise).
type WorkspaceRolesHandler struct {
	svc *workspaceroles.Service
}

// NewWorkspaceRolesHandler builds the handler.
func NewWorkspaceRolesHandler(svc *workspaceroles.Service) *WorkspaceRolesHandler {
	return &WorkspaceRolesHandler{svc: svc}
}

// Mount registers the routes.
func (h *WorkspaceRolesHandler) Mount(api *gin.RouterGroup, g middleware.Guard) {
	manage := g.Require(access.PermRolesManage)
	api.GET("/roles/assignments", g.RequireAny(access.PermRolesView, access.PermRolesManage), h.List)
	api.PUT("/roles/assignments", manage, h.Grant)
	api.DELETE("/roles/assignments", manage, h.Revoke)
	api.POST("/roles/requests/:id/approve", manage, h.Approve)
	api.POST("/roles/requests/:id/reject", manage, h.Reject)
}

type roleChangeInput struct {
	Subject workspaceroles.Subject `json:"subject"`
	Role    workspacerole.Role     `json:"role"`
}

// List is GET /roles/assignments: the workspace's role holdings, the
// changes waiting for a second administrator, and whether four eyes is on.
func (h *WorkspaceRolesHandler) List(c *gin.Context) {
	out, err := h.svc.List(c.Request.Context(), middleware.PrincipalFrom(c).TenantID)
	if err != nil {
		response.FromError(c, err)
		return
	}
	response.OK(c, out)
}

// Grant is PUT /roles/assignments {subject, role}: 200 applied, or 202 with
// the request a second administrator approves.
func (h *WorkspaceRolesHandler) Grant(c *gin.Context) { h.change(c, workspaceroles.OpGrant) }

// Revoke is DELETE /roles/assignments {subject, role}.
func (h *WorkspaceRolesHandler) Revoke(c *gin.Context) { h.change(c, workspaceroles.OpRevoke) }

func (h *WorkspaceRolesHandler) change(c *gin.Context, op workspaceroles.Op) {
	var in roleChangeInput
	if !bind(c, &in) {
		return
	}
	res, err := h.svc.Change(c.Request.Context(), middleware.PrincipalFrom(c), op, in.Subject, in.Role)
	if err != nil {
		response.FromError(c, err)
		return
	}
	answer(c, res)
}

// Approve is POST /roles/requests/:id/approve, by a second administrator.
func (h *WorkspaceRolesHandler) Approve(c *gin.Context) {
	res, err := h.svc.Approve(c.Request.Context(), middleware.PrincipalFrom(c), c.Param("id"))
	if err != nil {
		response.FromError(c, err)
		return
	}
	answer(c, res)
}

// Reject is POST /roles/requests/:id/reject.
func (h *WorkspaceRolesHandler) Reject(c *gin.Context) {
	res, err := h.svc.Reject(c.Request.Context(), middleware.PrincipalFrom(c), c.Param("id"))
	if err != nil {
		response.FromError(c, err)
		return
	}
	answer(c, res)
}

func answer(c *gin.Context, res workspaceroles.Result) {
	if res.Status == workspaceroles.StatusPending {
		response.Accepted(c, res)
		return
	}
	response.OK(c, res)
}
