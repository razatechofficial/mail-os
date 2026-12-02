package jwt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/razatechofficial/mail-os/domain/access"
)

// Config configures verification against IAM.
type Config struct {
	// Issuer is the IAM origin; discovery is {Issuer}/.well-known/openid-configuration.
	Issuer string
	// Audience is MailOS's resource identifier ("mailos") for services and
	// the browser users of spa applications.
	Audience string
	// ConsoleAudience is the console tokens' one audience
	// (MAILOS_CONSOLE_RESOURCE) and ConsoleClientID the console's one
	// client (MAILOS_CONSOLE_CLIENT_ID), its azp (IAM ADR 0001 D2, D12
	// step 1). Without ConsoleClientID no console token is accepted.
	ConsoleAudience string
	ConsoleClientID string
	CacheTTL        time.Duration
	ClockSkew       time.Duration
	// MinRefresh limits JWKS refetches for unknown kids (default 5s).
	MinRefresh time.Duration
	// JWKSURL reads keys from this key set instead of the discovery
	// document's jwks_uri: the IAM's ACS approval keys
	// ({Issuer}/.well-known/acs-approval-jwks.json), which sign
	// attestations and nothing else.
	JWKSURL    string
	HTTPClient *http.Client
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Verifier checks IAM-signed JWTs.
type Verifier struct {
	issuer          string
	audience        string
	consoleAudience string
	consoleClient   string
	skew            time.Duration
	keys            *keySet
	now             func() time.Time
}

// NewVerifier builds a verifier. Keys are fetched on first use, so MailOS
// starts while IAM is briefly unreachable and answers 503 meanwhile.
func NewVerifier(cfg Config) *Verifier {
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	skew := cfg.ClockSkew
	if skew <= 0 {
		skew = 60 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	minRefresh := cfg.MinRefresh
	if minRefresh <= 0 {
		minRefresh = minRefreshInterval
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	issuer := strings.TrimRight(strings.TrimSpace(cfg.Issuer), "/")
	return &Verifier{
		issuer:          issuer,
		audience:        cfg.Audience,
		consoleAudience: strings.TrimSpace(cfg.ConsoleAudience),
		consoleClient:   strings.TrimSpace(cfg.ConsoleClientID),
		skew:            skew,
		keys:            newKeySet(issuer, cfg.JWKSURL, ttl, minRefresh, client),
		now:             now,
	}
}

// Issuer is the IAM origin tokens must name.
func (v *Verifier) Issuer() string { return v.issuer }

// Audience is the audience service tokens and message signatures carry.
func (v *Verifier) Audience() string { return v.audience }

// ClockSkew is the tolerance applied to exp, iat and nbf.
func (v *Verifier) ClockSkew() time.Duration { return v.skew }

// Now is the verifier's clock.
func (v *Verifier) Now() time.Time { return v.now() }

// ErrInvalid wraps every reason a token is refused; the reason is logged,
// never returned to the caller.
var ErrInvalid = errors.New("invalid token")

// ErrWrongContext is a valid console token of the other context (IAM ADR
// 0001 D8, D12 step 2): a platform-context token (no tid) on the tenant
// API, or a tenant-context token (a tid) on the platform API. It is
// answered as an unknown path (404), never as "all tenants".
var ErrWrongContext = errors.New("the console token's context is not this API's")

// Kinds of signature refusal Verify reports beside ErrInvalid, so a caller
// such as the message-signature verifier can name the reason.
var (
	ErrType       = errors.New("the token type is not accepted")
	ErrUnknownKey = errors.New("the signing key is not published")
	ErrAlgorithm  = errors.New("the algorithm is not the signing key's")
	ErrSignature  = errors.New("the signature does not verify")
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// invalidAs is invalid that also wraps kind.
func invalidAs(kind error, format string, args ...any) error {
	return fmt.Errorf("%w: %w: %s", ErrInvalid, kind, fmt.Sprintf(format, args...))
}

// Verify checks raw's signature against IAM's JWKS and its typ header, and
// returns the claims. wantTypes are the accepted typ values (case-insensitive).
// It checks nothing else: callers validate the claims for their token kind.
func (v *Verifier) Verify(ctx context.Context, raw string, wantTypes ...string) (map[string]any, error) {
	jws, err := jose.ParseSigned(raw, Algorithms)
	if err != nil {
		return nil, invalid("parse: %v", err)
	}
	if len(jws.Signatures) != 1 {
		return nil, invalid("expected one signature")
	}
	h := jws.Signatures[0].Protected
	typ, _ := h.ExtraHeaders[jose.HeaderType].(string)
	if !slices.ContainsFunc(wantTypes, func(w string) bool { return strings.EqualFold(w, typ) }) {
		return nil, invalidAs(ErrType, "typ %q is not %v", typ, wantTypes)
	}
	if h.KeyID == "" {
		return nil, invalidAs(ErrUnknownKey, "no kid")
	}
	key, err := v.keys.key(ctx, h.KeyID)
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			return nil, err
		}
		return nil, invalidAs(ErrUnknownKey, "%v", err)
	}
	if !algorithmAllowed(key, h.Algorithm) {
		return nil, invalidAs(ErrAlgorithm, "alg %s is not the algorithm of key %s", h.Algorithm, h.KeyID)
	}
	payload, err := jws.Verify(key.Key)
	if err != nil {
		return nil, invalidAs(ErrSignature, "signature: %v", err)
	}
	var claims map[string]any
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil {
		return nil, invalid("claims: %v", err)
	}
	return claims, nil
}

// CheckTimes validates exp (required), iat (required, not in the future)
// and nbf, each with the clock skew.
func (v *Verifier) CheckTimes(claims map[string]any) error {
	now := v.now()
	exp, ok := NumericDate(claims, "exp")
	if !ok {
		return invalid("no exp")
	}
	if now.After(exp.Add(v.skew)) {
		return invalid("expired")
	}
	iat, ok := NumericDate(claims, "iat")
	if !ok {
		return invalid("no iat")
	}
	if iat.After(now.Add(v.skew)) {
		return invalid("iat in the future")
	}
	if nbf, ok := NumericDate(claims, "nbf"); ok && now.Before(nbf.Add(-v.skew)) {
		return invalid("not yet valid")
	}
	return nil
}

// accessTokenTypes are RFC 9068's access token typ values; IAM issues at+jwt.
var accessTokenTypes = []string{"at+jwt", "application/at+jwt"}

// oldAudiences are the two-client audiences of the IAM's earlier MailOS
// clients. No token for them is accepted (DEC-25: no overlap with the old
// pairs); they still count as MailOS audiences, so a token naming one of
// them beside another is refused everywhere.
var oldAudiences = []string{"mailos-tenant", "mailos-send", "mailos-platform"}

// tenantClaims are the claims that place a token in a tenant; a platform
// token carries none of them, not even empty.
var tenantClaims = []string{"tid", "tenant_id", "org_id", "organization_uuid"}

// accessClaims verifies an IAM access token's signature, type, issuer,
// times and subject, the checks every plane shares, and returns its claims
// and audiences. A token naming two MailOS audiences is refused on every
// plane.
func (v *Verifier) accessClaims(ctx context.Context, raw string) (map[string]any, []string, error) {
	claims, err := v.Verify(ctx, raw, accessTokenTypes...)
	if err != nil {
		return nil, nil, err
	}
	if _, isSET := claims["events"]; isSET {
		return nil, nil, invalid("security event token presented as an access token")
	}
	if iss, _ := claims["iss"].(string); strings.TrimRight(iss, "/") != v.issuer {
		return nil, nil, invalid("issuer %q", iss)
	}
	if err := v.CheckTimes(claims); err != nil {
		return nil, nil, err
	}
	if String(claims, "sub") == "" {
		return nil, nil, invalid("no sub")
	}
	aud := Audiences(claims)
	known := map[string]bool{}
	for _, a := range aud {
		if a == v.audience || a == "mailos" || (v.consoleAudience != "" && a == v.consoleAudience) || slices.Contains(oldAudiences, a) {
			known[a] = true
		}
	}
	if len(known) > 1 {
		return nil, nil, invalid("audience %v names more than one MailOS audience", aud)
	}
	return claims, aud, nil
}

// identity fills what every principal shares from the token's claims.
func identity(claims map[string]any) access.Principal {
	p := access.Principal{
		Subject:   String(claims, "sub"),
		ClientID:  String(claims, "client_id", "azp"),
		ACR:       String(claims, "acr"),
		AMR:       Strings(claims, "amr"),
		SessionID: String(claims, "sid"),
		TokenID:   String(claims, "jti"),
		Scopes:    Strings(claims, "scope"),
		Email:     String(claims, "email"),
	}
	p.EmailVerified, _ = claims["email_verified"].(bool)
	if t, ok := NumericDate(claims, "auth_time"); ok {
		p.AuthTime = t
	}
	if cnf, ok := claims["cnf"].(map[string]any); ok {
		p.DPoPThumbprint, _ = cnf["jkt"].(string)
	}
	_, p.Delegated = claims["act"]
	return p
}

// consoleToken reports whether aud and the client claims are the console's
// (IAM ADR 0001 D2, D12 step 1): aud exactly the console audience, azp
// the console's one client, a client_id beside it the same. ok is false
// for every other token; err is set for a token naming the console
// audience that is not exactly the console's.
func (v *Verifier) consoleToken(claims map[string]any, aud []string) (ok bool, err error) {
	if v.consoleAudience == "" || !slices.Contains(aud, v.consoleAudience) {
		return false, nil
	}
	if v.consoleClient == "" {
		return false, invalid("console tokens are not accepted: no console client is configured")
	}
	if len(aud) != 1 {
		return false, invalid("a console token has one audience, not %v", aud)
	}
	azp := String(claims, "azp")
	if azp != v.consoleClient {
		return false, invalid("the console token's azp %q is not the console's client", azp)
	}
	if cid := String(claims, "client_id"); cid != "" && cid != azp {
		return false, invalid("the console token's client_id %q is not its azp", cid)
	}
	return true, nil
}

// consoleContext is a verified console token's context (IAM ADR 0001 D8):
// a tid names one workspace; no tid is the platform context, and then the
// token carries no tenant claim at all, not even empty. A person, never a
// client, is the subject.
func consoleContext(claims map[string]any, p *access.Principal) (tenant bool, err error) {
	if uuid.Validate(p.Subject) != nil {
		return false, invalid("the console token's sub is not a user UUID")
	}
	if _, has := claims["tid"]; has {
		if p.TenantID == "" || uuid.Validate(p.TenantID) != nil {
			return false, invalid("the console token's tid is not a tenant UUID")
		}
		return true, nil
	}
	for _, k := range tenantClaims {
		if _, has := claims[k]; has {
			return false, invalid("a console token without tid carries %s", k)
		}
	}
	return false, nil
}

// Principal verifies an IAM access token for the tenant API (/api/v1,
// gRPC) and returns who it names.
//
//   - A service token (client credentials) has sub "client:<client_id>" and
//     must carry aud = Audience (contract §1).
//   - A console token (aud exactly the console audience, azp the console's
//     client) in tenant context (a tid) is a workspace member's. The same
//     token in platform context (no tid) is ErrWrongContext: the tenant
//     API answers 404, never "all tenants".
//   - Any other user token must name Audience and carry a tid: the browser
//     user of an application (Callers.ResolveBrowser decides; a token of a
//     client that is no application is refused there). No roles claim
//     is read: ACS decides.
//
// A token of an old two-client audience, and a security event token
// presented as an access token, are refused.
func (v *Verifier) Principal(ctx context.Context, raw string) (access.Principal, error) {
	claims, aud, err := v.accessClaims(ctx, raw)
	if err != nil {
		return access.Principal{}, err
	}
	p := identity(claims)
	sub := p.Subject
	p.TenantID = strings.ToLower(String(claims, "tid", "tenant_id"))
	p.OrgID = strings.ToLower(String(claims, "org_id", "organization_uuid"))
	// IAM's tenant and organization ids are UUIDs; anything else is not an
	// IAM token and must not become a tenant here.
	for name, v := range map[string]string{"tid": p.TenantID, "org_id": p.OrgID} {
		if v != "" && uuid.Validate(v) != nil {
			return access.Principal{}, invalid("%s is not a UUID", name)
		}
	}

	console, err := v.consoleToken(claims, aud)
	if err != nil {
		return access.Principal{}, err
	}
	if console {
		tenant, err := consoleContext(claims, &p)
		if err != nil {
			return access.Principal{}, err
		}
		if !tenant {
			return access.Principal{}, fmt.Errorf("%w: a platform-context token on the tenant API", ErrWrongContext)
		}
		p.Kind, p.Console, p.ClientID, p.Subject = access.KindUser, true, v.consoleClient, strings.ToLower(p.Subject)
		return p, nil
	}
	if !slices.Contains(aud, v.audience) {
		return access.Principal{}, invalid("token audience %v", aud)
	}
	if clientID, ok := strings.CutPrefix(sub, "client:"); ok {
		if clientID == "" || (p.ClientID != "" && p.ClientID != clientID) {
			return access.Principal{}, invalid("service token client_id does not match sub")
		}
		p.Kind = access.KindService
		p.ClientID = clientID
		return p, nil
	}
	// The console's client never obtains a token for the services'
	// audience: such a token is an old pair (DEC-25).
	if p.ClientID == "" || (v.consoleClient != "" && strings.EqualFold(p.ClientID, v.consoleClient)) {
		return access.Principal{}, invalid("user token for %v of client %q", aud, p.ClientID)
	}
	if p.TenantID == "" {
		return access.Principal{}, invalid("user token without tid")
	}
	// A person's permissions are ACS's (the guard asks); a roles claim,
	// if the IAM still releases one, is never read.
	p.Kind = access.KindUser
	return p, nil
}

// PlatformPrincipal verifies an IAM access token for the platform API
// (/api/platform/v1) and returns the platform account it names: a console
// token (aud exactly the console audience, azp the console's client) in
// platform context, that is with no tid and no tenant or organization
// claim at all, naming a person (sub a user UUID) and carrying no act.
// The same token in tenant context is ErrWrongContext (404). Every other
// token, service, application user or old platform token, is refused.
// Roles are not read from the token: ACS decides; the sign-in is the
// operation's assurance check, not this one's.
func (v *Verifier) PlatformPrincipal(ctx context.Context, raw string) (access.Principal, error) {
	claims, aud, err := v.accessClaims(ctx, raw)
	if err != nil {
		return access.Principal{}, err
	}
	console, err := v.consoleToken(claims, aud)
	if err != nil {
		return access.Principal{}, err
	}
	if !console {
		return access.Principal{}, invalid("platform API token audience %v is not the console's", aud)
	}
	p := identity(claims)
	p.TenantID = strings.ToLower(String(claims, "tid"))
	tenant, err := consoleContext(claims, &p)
	if err != nil {
		return access.Principal{}, err
	}
	if tenant {
		return access.Principal{}, fmt.Errorf("%w: a tenant-context token on the platform API", ErrWrongContext)
	}
	if _, has := claims["act"]; has {
		return access.Principal{}, invalid("a platform-context token carries act")
	}
	p.ClientID = v.consoleClient
	p.Subject = strings.ToLower(p.Subject)
	p.Kind, p.Console = access.KindPlatform, true
	return p, nil
}

// String returns the first non-empty string claim among keys.
func String(claims map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := claims[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// Strings reads a claim that is an array of strings or one
// space-separated string.
func Strings(claims map[string]any, key string) []string {
	switch v := claims[key].(type) {
	case string:
		return strings.Fields(v)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// Audiences reads aud, a string or an array (RFC 7519 §4.1.3).
func Audiences(claims map[string]any) []string { return Strings(claims, "aud") }

// NumericDate reads a NumericDate claim (seconds since the epoch).
func NumericDate(claims map[string]any, key string) (time.Time, bool) {
	var sec float64
	switch v := claims[key].(type) {
	case json.Number:
		f, err := v.Float64()
		if err != nil {
			return time.Time{}, false
		}
		sec = f
	case float64:
		sec = v
	default:
		return time.Time{}, false
	}
	if sec <= 0 {
		return time.Time{}, false
	}
	return time.Unix(int64(sec), 0).UTC(), true
}
