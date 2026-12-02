package middleware

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/razatechofficial/mail-os/domain/access"
	"github.com/razatechofficial/mail-os/domain/platformrole"
	apperrors "github.com/razatechofficial/mail-os/pkg/errors"
	"github.com/razatechofficial/mail-os/pkg/logger"
	"github.com/razatechofficial/mail-os/pkg/stepup"
	"github.com/razatechofficial/mail-os/transport/http/response"
)

// PlatformChecker asks ACS whether a platform account holds platform
// permissions now, in one call (infrastructure/acs.Platform).
type PlatformChecker interface {
	AllowedEach(ctx context.Context, subject string, perms []platformrole.Permission) ([]bool, error)
}

// PlatformRoleMessage is the 403 message on the platform API (DEC-21): it
// names no permission.
const PlatformRoleMessage = "Your platform role does not allow this. Activate a MailOS platform role in the IAM."

// PlatformStepUpMessage is the 401 message of a sign-in too weak or too
// old for the operation (RFC 9470); the console signs in again with the
// challenge's acr_values and max_age.
const PlatformStepUpMessage = "Confirm it is you: this operation needs a stronger or more recent sign-in"

// errNoOperationClass: a platform route whose permission is outside the
// operation table is never served (500, fail closed).
var errNoOperationClass = errors.New("platform route outside the operation table")

// PlatformGuard decides each platform route in IAM ADR 0001 D12 order,
// after PlatformAuth (steps 1 and 2: the console's token in platform
// context): step 4, the entry gate mailos/platform#operate (missing: 404,
// the body of an unknown path) and the route's permission (missing: 403,
// generic), both asked in ACS on every request, since roles are activated
// for hours and end in ACS; then step 5, the operation's assurance from
// the operation table (acr by rank, auth_time within max_age; short: 401
// insufficient_user_authentication with the class's acr_values and
// max_age, only to a caller who passed the permission check). ACS not
// answering is 503, never an allow.
type PlatformGuard struct {
	ACS   PlatformChecker
	Audit Auditor
	// Operations is the operation table (zero: access.DefaultOperations).
	Operations access.Operations
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Require guards a route that performs perm's operation.
func (g PlatformGuard) Require(perm platformrole.Permission) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx := c.Request.Context()
		p, ok := access.FromContext(ctx)
		if !ok || !p.IsPlatform() {
			unauthorized(c, "Bearer", MissingTokenMessage)
			return
		}
		cl, known := platformrole.ClassOf(perm)
		if _, inTable := g.Operations.Requirement(cl); !known || !inTable {
			response.FromError(c, errNoOperationClass)
			return
		}
		if g.ACS == nil {
			response.FromError(c, apperrors.Unavailable("the platform API is not configured (no authorization service)"))
			return
		}
		allowed, err := g.ACS.AllowedEach(ctx, p.Subject, []platformrole.Permission{platformrole.Operate, perm})
		if err == nil && len(allowed) != 2 {
			err = errors.New("ACS answered the wrong number of checks")
		}
		if err != nil {
			logger.FromContext(ctx).Error("platform permission check", logger.String("permission", string(perm)), logger.Err(err))
			response.FromError(c, apperrors.Unavailable("the authorization service is unavailable; try again shortly"))
			return
		}
		if !allowed[0] {
			g.deny(c, "platform_operate", platformrole.Operate)
			NotFound(c)
			return
		}
		if !allowed[1] {
			g.deny(c, "platform_permission", perm)
			response.FromError(c, apperrors.Forbidden(PlatformRoleMessage))
			return
		}
		now := time.Now()
		if g.Now != nil {
			now = g.Now()
		}
		if err := g.Operations.Assure(p, cl, now); err != nil {
			logger.SecurityWarn("platform operation needs a stronger or newer sign-in", logger.String("route", c.FullPath()),
				logger.String("class", string(cl)), logger.String("acr", p.ACR), logger.Err(err))
			var ae *access.AssuranceError
			if !errors.As(err, &ae) {
				// A class outside the table, or a delegated token: no sign-in helps.
				response.FromError(c, apperrors.Forbidden(PlatformRoleMessage))
				return
			}
			platformChallenge(c, p, ae.Requirement)
			return
		}
		c.Next()
	}
}

// platformChallenge answers RFC 9470 §3: 401
// insufficient_user_authentication with the requirement's acr_values and
// max_age, in the token's scheme.
func platformChallenge(c *gin.Context, p access.Principal, req access.Requirement) {
	scheme := "Bearer"
	if p.DPoPThumbprint != "" {
		scheme = "DPoP"
	}
	ch := stepup.Challenge{ACRValues: []string{req.ACR}, MaxAge: req.MaxAge, Description: "a stronger or more recent sign-in is required"}
	c.Header("WWW-Authenticate", ch.Header(scheme))
	response.Abort(c, http.StatusUnauthorized, &response.Error{Code: apperrors.CodeInsufficientUserAuthentication,
		Message: PlatformStepUpMessage, ACRValues: req.ACR, MaxAge: ch.MaxAgeSeconds()})
}

func (g PlatformGuard) deny(c *gin.Context, reason string, perm platformrole.Permission) {
	if g.Audit == nil {
		return
	}
	meta := map[string]any{"reason": reason, "permission": string(perm), "route": c.FullPath(), "method": c.Request.Method}
	if err := g.Audit.Append(c.Request.Context(), "platform_api", c.FullPath(), "access_denied", meta); err != nil {
		logger.Error("audit access_denied", logger.Err(err))
	}
}
