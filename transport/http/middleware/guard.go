package middleware

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/razatechofficial/mail-os/domain/access"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
	apperrors "github.com/razatechofficial/mail-os/pkg/errors"
	"github.com/razatechofficial/mail-os/pkg/logger"
	"github.com/razatechofficial/mail-os/pkg/metrics"
	"github.com/razatechofficial/mail-os/pkg/stepup"
	"github.com/razatechofficial/mail-os/transport/http/response"
)

// StepUpMessage is the 401 message of a permitted caller whose sign-in is
// too weak or too old for the operation.
const StepUpMessage = "Confirm it is you: sign in again"

// RoleRefusedMessage is the 403 message of a person whose MailOS roles do
// not allow the action. It names no permission (DEC-21).
const RoleRefusedMessage = "Your MailOS role does not allow this action"

// unavailableRetry is the Retry-After of a 503 when ACS cannot answer.
const unavailableRetry = 5

// Workspace decides a console user's permissions in their workspace: ACS,
// module v2 (acs.Workspace). Its errors are acs's: ErrNotEnabled and
// ErrSubjectNotInTenant mean "not this person's MailOS", anything else
// that ACS could not decide.
type Workspace interface {
	DecideEach(ctx context.Context, tenant, subject string, perms []workspacerole.Permission) ([]bool, error)
}

// Guard enforces a route's permission and then the operation table (IAM
// ADR 0001 D12): a console user's permissions are ACS's (Workspace), a
// service's and a spa user's the application registry's.
type Guard struct {
	// Operations is the operation table (zero: access.DefaultOperations).
	Operations access.Operations
	// Workspace is ACS's tenant plane. Without it every console user is
	// answered 503: nothing falls back to roles in the token.
	Workspace Workspace
	// Tenants provisions a person's tenant once ACS has found MailOS
	// enabled there.
	Tenants TenantEnsurer
	Audit   Auditor
	Now     func() time.Time
}

// Require is RequireAny with one permission.
func (g Guard) Require(perm access.Permission) gin.HandlerFunc { return g.RequireAny(perm) }

// RequireAny admits a caller holding any of perms, in D12's order (the
// route's class in the operation table is the first permission's: a read
// that administrators may also reach stays a read):
//
//   - console users ask ACS, in one CheckBulk on mailos/workspace:<tid>,
//     whether MailOS is enabled there, whether they hold access and the
//     route's permissions. tid is always the token's. Not enabled, or not
//     a member: 404 as for anything that never existed. ACS down or
//     refusing MailOS's own request: 503 with Retry-After, fail closed. No
//     role at all, or not this one: 403 naming no permission (DEC-21);
//   - services and spa users are the application registry's (Principal.Can);
//   - then the operation table (D12 step 5): a permitted person whose
//     sign-in is weaker or older than the permission's class gets 401
//     INSUFFICIENT_USER_AUTHENTICATION with the RFC 9470 challenge
//     (acr_values and/or max_age, as pkg/stepup writes it), so the console
//     re-authorizes on the same client and retries. A caller without the
//     permission never sees a challenge (RFC 9470 §9). A delegated token on
//     a sensitive operation is 403: a new sign-in cannot help.
//
// Every refusal is audited with its decision source.
func (g Guard) RequireAny(perms ...access.Permission) gin.HandlerFunc {
	if len(perms) == 0 {
		panic("middleware: RequireAny needs a permission")
	}
	return func(c *gin.Context) {
		p, ok := access.FromContext(c.Request.Context())
		if !ok {
			unauthorized(c, "Bearer", MissingTokenMessage)
			return
		}
		var perm access.Permission
		if decidedByACS(p) {
			if perm, ok = g.decide(c, p, perms); !ok {
				return
			}
		} else {
			i := slices.IndexFunc(perms, p.Can)
			if i < 0 {
				g.record(c, "access_denied", map[string]any{"reason": "permission", "permission": string(perms[0]), "decision_source": "registry"})
				response.FromError(c, apperrors.Forbidden(RoleRefusedMessage))
				return
			}
			perm = perms[i]
		}
		if !g.assure(c, p, perm, access.ClassOf(perms[0])) {
			return
		}
		if decidedByACS(p) && g.Tenants != nil {
			if err := g.Tenants.Ensure(c.Request.Context(), p.TenantID); err != nil {
				response.FromError(c, err)
				return
			}
		}
		c.Next()
	}
}

// decidedByACS reports a console user: a person, not a spa application's
// browser user (the registry's).
func decidedByACS(p access.Principal) bool { return p.Kind == access.KindUser && !p.SelfService }

// decide asks ACS for a console user and returns the permission that
// admits them; false means the request was answered.
func (g Guard) decide(c *gin.Context, p access.Principal, perms []access.Permission) (access.Permission, bool) {
	if g.Workspace == nil {
		g.record(c, "access_denied", map[string]any{"reason": "acs_not_configured", "decision_source": "acs"})
		g.unavailable(c)
		return "", false
	}
	ask := []workspacerole.Permission{workspacerole.Access}
	for _, perm := range perms {
		if wp := workspacerole.Of(perm); workspacerole.Checkable(wp) && !slices.Contains(ask, wp) {
			ask = append(ask, wp)
		}
	}
	got, err := g.Workspace.DecideEach(c.Request.Context(), p.TenantID, p.Subject, ask)
	if err != nil {
		g.refuseACS(c, err)
		return "", false
	}
	for _, perm := range perms {
		if i := slices.Index(ask, workspacerole.Of(perm)); i > 0 && got[i] {
			return perm, true
		}
	}
	reason := "permission"
	if !got[0] {
		reason = "no_role"
	}
	g.record(c, "access_denied", map[string]any{"reason": reason, "permission": string(perms[0]), "decision_source": "acs"})
	if !got[0] {
		response.FromError(c, apperrors.Forbidden(NoRoleMessage))
	} else {
		response.FromError(c, apperrors.Forbidden(RoleRefusedMessage))
	}
	return "", false
}

// refuseACS answers an ACS outcome that decided nothing about the
// permission: 404 for "not MailOS's workspace for this person", 503
// otherwise. Every outcome is counted by reason. A workspace without an
// ACS binding is an expected state until its tenant.bind is approved, so
// it logs at info, once per workspace per unboundLogEvery; ACS failing
// (unreachable, a bad answer, refusing MailOS's own request) logs ERROR.
func (g Guard) refuseACS(c *gin.Context, err error) {
	refusal := acs.RefusalOf(err)
	metrics.ACSWorkspaceRefusal(refusal)
	switch refusal {
	case acs.RefusalNotBound, acs.RefusalNotEnabled, acs.RefusalNotInWorkspace:
		if refusal == acs.RefusalNotBound {
			tenant := requestTenant(c)
			if ok, suppressed := unboundLog.allow(tenant, g.now()); ok {
				logger.Info("acs: workspace not bound to MailOS; its requests are answered 404 until its ACS tenant.bind is approved",
					logger.String("tenant", tenant), logger.String("reason", refusal), logger.String("acs_reason", acs.Reason(err)),
					logger.Int("suppressed", suppressed))
			}
		}
		reason := "not_enabled"
		if errors.Is(err, acs.ErrSubjectNotInTenant) {
			reason = "not_in_workspace"
		}
		g.record(c, "access_denied", map[string]any{"reason": reason, "decision_source": "acs"})
		response.FromError(c, apperrors.NotFound("not found"))
	default:
		logger.Error("acs: tenant plane decision failed", logger.String("route", c.FullPath()), logger.String("reason", refusal), logger.Err(err))
		g.unavailable(c)
	}
}

func requestTenant(c *gin.Context) string {
	p, _ := access.FromContext(c.Request.Context())
	return p.TenantID
}

func (g Guard) unavailable(c *gin.Context) {
	e := apperrors.Unavailable("the authorization service is unavailable; try again shortly")
	e.RetryAfterSeconds = unavailableRetry
	response.FromError(c, e)
}

// Allowed answers one more permission for the request's console user, for
// a handler whose behaviour depends on it (the template editor's raw-HTML
// mode). Anyone else, and any ACS error, is false: fail closed.
func (g Guard) Allowed(c *gin.Context, perm workspacerole.Permission) bool {
	p, ok := access.FromContext(c.Request.Context())
	if !ok || !decidedByACS(p) || g.Workspace == nil {
		return false
	}
	got, err := g.Workspace.DecideEach(c.Request.Context(), p.TenantID, p.Subject, []workspacerole.Permission{perm})
	if err != nil {
		logger.Warn("acs: permission check failed; refused", logger.String("permission", string(perm)), logger.Err(err))
		return false
	}
	return got[0]
}

// Capabilities lists the request's console user's mailos/workspace
// permissions (every role permission and ManageRoles they hold), in one
// CheckBulk, for the console to reflect (it never enforces: D12). Errors
// are acs's, for response.FromError after Translate.
func (g Guard) Capabilities(c *gin.Context) ([]workspacerole.Permission, error) {
	p, ok := access.FromContext(c.Request.Context())
	if !ok || !decidedByACS(p) {
		return nil, nil
	}
	if g.Workspace == nil {
		return nil, acs.ErrUnavailable
	}
	perms := append(workspacerole.AllPermissions(), workspacerole.ManageRoles)
	got, err := g.Workspace.DecideEach(c.Request.Context(), p.TenantID, p.Subject, perms)
	if err != nil {
		return nil, err
	}
	var out []workspacerole.Permission
	for i, ok := range got {
		if ok {
			out = append(out, perms[i])
		}
	}
	return out, nil
}

// RefuseACS answers an ACS error a handler met: 404 when MailOS is not
// this person's, else 503 with Retry-After.
func (g Guard) RefuseACS(c *gin.Context, err error) { g.refuseACS(c, err) }

// assure applies the operation table to a console user (D12 step 5);
// services and spa users are the application registry's. false means the
// request was answered.
func (g Guard) assure(c *gin.Context, p access.Principal, perm access.Permission, class access.Class) bool {
	if !decidedByACS(p) {
		return true
	}
	err := g.Operations.Assure(p, class, g.now())
	if err == nil {
		return true
	}
	g.record(c, "step_up_required", map[string]any{"permission": string(perm), "class": string(class), "reason": err.Error()})
	var ae *access.AssuranceError
	if !errors.As(err, &ae) {
		// Delegated, or a class outside the table: no sign-in helps.
		response.FromError(c, apperrors.Forbidden(err.Error()))
		return false
	}
	ch := stepup.Challenge{Description: "A more recent or stronger sign-in is required"}
	if ae.Weak {
		ch.ACRValues = []string{ae.ACR}
	}
	if ae.MaxAge > 0 {
		ch.MaxAge = ae.MaxAge
	}
	scheme := "Bearer"
	if p.DPoPThumbprint != "" {
		scheme = "DPoP"
	}
	c.Header("WWW-Authenticate", ch.Header(scheme))
	e := &response.Error{Code: apperrors.CodeInsufficientUserAuthentication, Message: StepUpMessage, MaxAge: ch.MaxAgeSeconds()}
	if len(ch.ACRValues) > 0 {
		e.ACRValues = ch.ACRValues[0]
	}
	response.Abort(c, http.StatusUnauthorized, e)
	return false
}

func (g Guard) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func (g Guard) record(c *gin.Context, action string, meta map[string]any) {
	if g.Audit == nil {
		return
	}
	meta["route"], meta["method"] = c.FullPath(), c.Request.Method
	if err := g.Audit.Append(c.Request.Context(), "api", c.FullPath(), action, meta); err != nil {
		logger.Error("audit "+action, logger.Err(err))
	}
}
