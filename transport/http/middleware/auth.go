package middleware

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/razatechofficial/mail-os/domain/access"
	domainapp "github.com/razatechofficial/mail-os/domain/application"
	"github.com/razatechofficial/mail-os/infrastructure/dpop"
	"github.com/razatechofficial/mail-os/infrastructure/jwt"
	apperrors "github.com/razatechofficial/mail-os/pkg/errors"
	"github.com/razatechofficial/mail-os/pkg/logger"
	"github.com/razatechofficial/mail-os/transport/http/response"
)

// TokenVerifier verifies IAM access tokens.
type TokenVerifier interface {
	Principal(ctx context.Context, raw string) (access.Principal, error)
}

// ProofChecker enforces DPoP binding (RFC 9449).
type ProofChecker interface {
	Check(ctx context.Context, r *http.Request, scheme, accessToken, jkt, htu string) error
}

// TenantEnsurer provisions a user's tenant on first use and refuses a
// tenant MailOS is disabled for.
type TenantEnsurer interface {
	Ensure(ctx context.Context, tenantID string) error
}

// Callers resolves the application behind a token
// (applications.Service): a service token's client must be an active
// server application, and a user token issued to a spa application's
// client becomes a self-service principal.
type Callers interface {
	ResolveService(ctx context.Context, p access.Principal) (domainapp.Application, access.Principal, error)
	ResolveBrowser(ctx context.Context, p access.Principal) (domainapp.Application, access.Principal, bool, error)
}

// Auditor records refusals.
type Auditor interface {
	Append(ctx context.Context, resourceType, resourceID, action string, metadata map[string]any) error
}

// Auth authenticates /api/v1 requests with IAM access tokens.
type Auth struct {
	Verifier TokenVerifier
	DPoP     ProofChecker
	Tenants  TenantEnsurer
	Apps     Callers
	Audit    Auditor
	// TrustForwarded believes X-Forwarded-Proto/Host for the DPoP htu
	// (only when HTTP_TRUSTED_PROXIES is configured).
	TrustForwarded bool
}

// MissingTokenMessage is the 401 message for a request without a token.
const MissingTokenMessage = "missing or invalid authorization header"

// NoRoleMessage tells a signed-in member of an enabled workspace why they
// have no access (contract §5: no role means no access, with a clear
// message). It names no permission (DEC-21).
const NoRoleMessage = "Your account has no MailOS role in this workspace. Ask a workspace administrator to assign one."

// CallerRefusedMessage is the 403 message for a client that is no active
// application of the tenant; the reason is audited, not returned.
const CallerRefusedMessage = "this client is not an active MailOS application for this tenant"

// Required verifies the token (and its DPoP proof when bound), resolves
// the application of a service or browser client (the application decides
// the tenant, and provisions it), and puts the principal in the request
// context. A console user's access is ACS's, decided by the route's Guard
// (which provisions their tenant once ACS finds MailOS enabled there): the
// token's roles claim means nothing.
func (a *Auth) Required() gin.HandlerFunc {
	return func(c *gin.Context) {
		scheme, raw := bearer(c.GetHeader("Authorization"))
		if raw == "" {
			unauthorized(c, "Bearer", MissingTokenMessage)
			return
		}
		ctx := c.Request.Context()
		p, err := a.Verifier.Principal(ctx, raw)
		if err != nil {
			if errors.Is(err, jwt.ErrUnavailable) {
				response.FromError(c, apperrors.Unavailable("the identity provider is unavailable; try again shortly"))
				return
			}
			if errors.Is(err, jwt.ErrWrongContext) {
				// IAM ADR 0001 D12 step 2: a platform-context token names no
				// tenant, so no tenant path exists for it (AT-10).
				logger.SecurityWarn("console token of the platform context on the tenant API", logger.String("route", c.FullPath()))
				NotFound(c)
				return
			}
			logger.SecurityWarn("access token refused", logger.Err(err), logger.String("route", c.FullPath()))
			unauthorized(c, "Bearer", "invalid or expired token")
			return
		}
		if a.DPoP != nil {
			if err := a.DPoP.Check(ctx, c.Request, scheme, raw, p.DPoPThumbprint, dpop.RequestURI(c.Request, a.TrustForwarded)); err != nil {
				if errors.Is(err, dpop.ErrUnavailable) {
					response.FromError(c, apperrors.Unavailable("the replay cache is unavailable; try again shortly"))
					return
				}
				logger.SecurityWarn("dpop proof refused", logger.Err(err), logger.String("route", c.FullPath()))
				c.Header("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
				response.Abort(c, http.StatusUnauthorized, &response.Error{Code: apperrors.CodeUnauthorized, Message: "invalid DPoP proof"})
				return
			}
		}
		ctx = access.WithPrincipal(ctx, p)
		c.Request = c.Request.WithContext(ctx)
		resolved, ok := a.resolve(c, p)
		if !ok {
			return
		}
		ctx = access.WithPrincipal(ctx, resolved)
		c.Request = c.Request.WithContext(ctx)
		if !decidedByACS(resolved) {
			if err := a.Tenants.Ensure(ctx, resolved.TenantID); err != nil {
				response.FromError(c, err)
				return
			}
		}
		c.Next()
	}
}

// resolve applies the application registry to p. A refusal is audited
// with its reason and answered 403; false means the request was answered.
// A console token is never an application's. Any other user token must be
// an application's browser user: a user token of a client that is neither
// the console nor an application (an old two-client pair, DEC-25) is 401.
func (a *Auth) resolve(c *gin.Context, p access.Principal) (access.Principal, bool) {
	ctx := c.Request.Context()
	var err error
	isApp := false
	switch {
	case p.Console:
		return p, true
	case a.Apps == nil && p.IsService():
		// Without a registry no service is an application (fail closed).
		err = domainapp.ErrUnknownClient
	case a.Apps == nil:
	case p.IsService():
		_, p, err = a.Apps.ResolveService(ctx, p)
	default:
		_, p, isApp, err = a.Apps.ResolveBrowser(ctx, p)
	}
	if err == nil && !p.IsService() && !isApp {
		a.deny(c, "not_console_or_application", "")
		logger.SecurityWarn("user token of a client that is neither the console nor an application", logger.String("route", c.FullPath()),
			logger.String("client_id", p.ClientID))
		unauthorized(c, "Bearer", "invalid or expired token")
		return p, false
	}
	if err == nil {
		return p, true
	}
	reason := domainapp.Reason(err)
	if reason == "" {
		response.FromError(c, err)
		return p, false
	}
	a.deny(c, reason, "")
	msg := CallerRefusedMessage
	if !domainapp.Identity(err) {
		msg = err.Error()
	}
	response.FromError(c, apperrors.Forbidden(msg))
	return p, false
}

func (a *Auth) deny(c *gin.Context, reason, perm string) {
	if a.Audit == nil {
		return
	}
	meta := map[string]any{"reason": reason, "route": c.FullPath(), "method": c.Request.Method}
	if p, ok := access.FromContext(c.Request.Context()); ok && p.ClientID != "" {
		meta["client_id"] = p.ClientID
	}
	if perm != "" {
		meta["permission"] = perm
	}
	if err := a.Audit.Append(c.Request.Context(), "api", c.FullPath(), "access_denied", meta); err != nil {
		logger.Error("audit access_denied", logger.Err(err))
	}
}

// bearer splits "Bearer <t>" or "DPoP <t>".
func bearer(h string) (scheme, token string) {
	h = strings.TrimSpace(h)
	for _, s := range []string{"Bearer", "DPoP"} {
		if len(h) > len(s)+1 && strings.EqualFold(h[:len(s)], s) && h[len(s)] == ' ' {
			return s, strings.TrimSpace(h[len(s)+1:])
		}
	}
	return "", ""
}

// NotFound answers 404 with the body of a path that does not exist (IAM
// ADR 0001 D7): the wrong context, a product not enabled, a resource the
// caller cannot see. The router answers unknown paths with it too.
func NotFound(c *gin.Context) {
	response.FromError(c, apperrors.ErrNotFound)
}

func unauthorized(c *gin.Context, scheme, message string) {
	c.Header("WWW-Authenticate", scheme+` error="invalid_token"`)
	response.Abort(c, http.StatusUnauthorized, &response.Error{Code: apperrors.CodeUnauthorized, Message: message})
}

// PrincipalFrom returns the request's principal (set by Required).
func PrincipalFrom(c *gin.Context) access.Principal {
	p, _ := access.FromContext(c.Request.Context())
	return p
}
