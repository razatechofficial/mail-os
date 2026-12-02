package middleware

import (
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/razatechofficial/mail-os/domain/access"
	apperrors "github.com/razatechofficial/mail-os/pkg/errors"
	"github.com/razatechofficial/mail-os/pkg/logger"
	"github.com/razatechofficial/mail-os/pkg/stepup"
	"github.com/razatechofficial/mail-os/transport/http/response"
)

// StepUpMessage is the 401 message of a permitted caller whose sign-in is
// too weak or too old for the operation.
const StepUpMessage = "Confirm it is you: sign in again"

// Guard checks a route's permission and then the operation table.
type Guard struct {
	// Operations is the operation table (zero: access.DefaultOperations).
	Operations access.Operations
	Audit      Auditor
	Now        func() time.Time
}

// Require refuses a principal whose roles lack perm (403 FORBIDDEN, no
// challenge: RFC 9470 §9). A permitted person whose sign-in is weaker or
// older than perm's class allows gets 401 INSUFFICIENT_USER_AUTHENTICATION
// with the RFC 9470 challenge in WWW-Authenticate (acr_values and/or
// max_age, as pkg/stepup writes it), so the console re-authorizes on the
// same client and retries. A delegated token on a sensitive operation is
// 403: a new sign-in cannot help. Every refusal is audited.
func (g Guard) Require(perm access.Permission) gin.HandlerFunc {
	return func(c *gin.Context) {
		p, ok := access.FromContext(c.Request.Context())
		if !ok {
			unauthorized(c, "Bearer", MissingTokenMessage)
			return
		}
		if !p.Can(perm) {
			g.record(c, "access_denied", map[string]any{"reason": "permission", "permission": string(perm)})
			response.FromError(c, apperrors.Forbidden("Your MailOS role does not allow this action"))
			return
		}
		if !g.assure(c, p, perm) {
			return
		}
		c.Next()
	}
}

// assure applies the operation table to a console user (D12 step 5);
// services and spa users are the application registry's. false means the
// request was answered.
func (g Guard) assure(c *gin.Context, p access.Principal, perm access.Permission) bool {
	if p.Kind != access.KindUser || p.SelfService {
		return true
	}
	class := access.ClassOf(perm)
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
