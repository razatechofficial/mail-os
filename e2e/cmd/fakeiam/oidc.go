//go:build e2e

package main

// OIDC provider mode (-oidc-client-id): enough of IAM's authorization
// server for the MailOS console's BFF to sign in through it in its
// Playwright suite. It is deterministic: the user is the persona registered
// for the login_hint (POST /test/oidc/users, behind the mint token), with no
// login page. Authorization Code with PKCE (S256 only), exact redirect
// URIs, one-time codes, rotating refresh tokens, revocation and logout.
//
// One client, the MailOS console's (IAM ADR 0001 D2): it signs in
// workspace members and platform accounts alike. The authorization request
// must name resource=mailos-console and nothing else (invalid_target
// otherwise); the context is the persona's: a workspace member's tokens
// carry its tid, a platform account's ("platform": true) none (a
// persona's roles go to the fake ACS with -acs-control, never into a
// token). Access
// tokens are console tokens (aud exactly mailos-console, azp the client);
// the id_token's aud is the client. Switching workspace is a new
// authorization: re-register the persona with another tid first (an
// authorization without a login_hint signs the last persona in again). The IAM
// is no audience of a console token, so /oauth/userinfo and the IAM API
// refuse it (401 invalid_token), as the IAM does (D10 item 5).
//
//	GET  /oauth/authorize                       302 to redirect_uri?code&state&iss
//	POST /oauth/token                           authorization_code | refresh_token
//	GET  /oauth/userinfo                        401 for a console token
//	POST /oauth/revoke                          200 (RFC 7009)
//	GET  /oauth/logout                          302 to post_logout_redirect_uri
//	GET  /api/iam/auth/frontchannel-logout      ends the IdP session, 302 to return_to (the end-session URL)
//	POST /test/oidc/users                       {"login_hint","sub","tid","org_id","roles","tenant_role","acr","email","name","auth_age_seconds","platform"}

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/razatechofficial/mail-os/internal/testutil/fakeiam"
)

const (
	codeLifetime = time.Minute
	tokenTTL     = 10 * time.Minute
)

type persona struct {
	LoginHint string `json:"login_hint"`
	Subject   string `json:"sub"`
	Tenant    string `json:"tid"`
	Org       string `json:"org_id"`
	// Roles are the persona's MailOS roles in ACS (not in any token);
	// TenantRole its IAM role in the workspace (owner, admin or member).
	Roles          []string `json:"roles"`
	TenantRole     string   `json:"tenant_role"`
	ACR            string   `json:"acr"`
	Email          string   `json:"email"`
	Name           string   `json:"name"`
	AuthAgeSeconds int64    `json:"auth_age_seconds"`
	// Platform marks a platform account: its tokens carry no tenant.
	Platform bool `json:"platform"`
}

// client is the console's OIDC client.
type client struct {
	id         string
	secret     []byte
	redirects  []string
	logoutURIs []string
}

type grant struct {
	client      *client
	p           persona
	redirectURI string
	challenge   string
	nonce       string
	sid         string
	authTime    time.Time
	expires     time.Time
}

type provider struct {
	iam     *fakeiam.IAM
	clients map[string]*client
	// acs, when set, puts each workspace persona in the fake ACS.
	acs *acsBridge

	mu       sync.Mutex
	personas map[string]persona
	codes    map[string]grant
	refresh  map[string]grant
	// sessions are each persona's IdP session (sid): a re-authentication
	// (prompt=login) keeps it, as the IAM's step-up of a session does; a
	// plain sign-in starts a new one.
	sessions map[string]string
	// session is the login_hint of the last sign-in: the IdP session of the
	// suite's one browser (Playwright runs one worker), which an
	// authorization request without a login_hint (a workspace switch's
	// prompt=select_account) signs in again, as the IAM's session cookie does.
	session string
}

func newProvider(iam *fakeiam.IAM) *provider {
	return &provider{iam: iam, clients: map[string]*client{}, personas: map[string]persona{}, codes: map[string]grant{},
		refresh: map[string]grant{}, sessions: map[string]string{}}
}

// add registers a client.
func (o *provider) add(c *client) { o.clients[c.id] = c }

func (o *provider) mount(mux *http.ServeMux, m *minter) {
	mux.HandleFunc("GET /.well-known/openid-configuration", o.discovery)
	mux.HandleFunc("GET /oauth/authorize", o.authorize)
	mux.HandleFunc("GET /oauth/userinfo", o.userinfo)
	mux.HandleFunc("POST /oauth/revoke", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /oauth/logout", o.logout)
	// The IAM's hop before end_session that forgets the account's SSO
	// entry: here, the browser's IdP session; then on to the logout.
	mux.HandleFunc("GET /api/iam/auth/frontchannel-logout", o.frontchannelLogout)
	// The IAM API: a console token names no IAM audience.
	mux.HandleFunc("/api/v1/", o.iamAPI)
	mux.HandleFunc("POST /test/oidc/users", m.guard(o.register))
}

func (o *provider) discovery(w http.ResponseWriter, _ *http.Request) {
	iss := o.iam.Issuer
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer": iss, "jwks_uri": iss + "/.well-known/jwks.json",
		"authorization_endpoint": iss + "/oauth/authorize", "token_endpoint": iss + "/oauth/token",
		"userinfo_endpoint": iss + "/oauth/userinfo", "revocation_endpoint": iss + "/oauth/revoke",
		"end_session_endpoint": iss + "/oauth/logout", "response_types_supported": []string{"code"},
		"code_challenge_methods_supported": []string{"S256"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
		"authorization_response_iss_parameter_supported": true,
	})
}

func (o *provider) register(w http.ResponseWriter, r *http.Request) {
	var p persona
	if !decode(w, r, &p) {
		return
	}
	switch {
	case p.LoginHint == "":
		writeError(w, http.StatusBadRequest, "login_hint is required")
		return
	case p.Platform && (p.Tenant != "" || p.Org != "" || len(p.Roles) > 0):
		writeError(w, http.StatusBadRequest, "a platform account has no tid, org_id or roles (ACS holds its roles)")
		return
	case !p.Platform && p.Tenant == "":
		writeError(w, http.StatusBadRequest, "tid is required (or platform: true)")
		return
	}
	if p.Subject == "" {
		p.Subject = uuid.NewString()
	}
	if !p.Platform {
		if err := o.acs.person(p.Tenant, p.Subject, p.TenantRole, p.Roles); err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
	}
	o.mu.Lock()
	o.personas[p.LoginHint] = p
	o.mu.Unlock()
	writeJSON(w, http.StatusOK, p)
}

func oauthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

// redirectError answers an authorization request with an OAuth error at
// the client's redirect URI (RFC 6749 §4.1.2.1).
func (o *provider) redirectError(w http.ResponseWriter, r *http.Request, redirect, state, code, desc string) {
	u, _ := url.Parse(redirect)
	rq := u.Query()
	rq.Set("error", code)
	rq.Set("error_description", desc)
	rq.Set("state", state)
	rq.Set("iss", o.iam.Issuer)
	u.RawQuery = rq.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (o *provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cl, ok := o.clients[q.Get("client_id")]
	if !ok {
		oauthError(w, http.StatusBadRequest, "invalid_client", "unknown client")
		return
	}
	redirect := q.Get("redirect_uri")
	if !slices.Contains(cl.redirects, redirect) {
		oauthError(w, http.StatusBadRequest, "invalid_request", "redirect_uri is not registered")
		return
	}
	if q.Get("response_type") != "code" || q.Get("state") == "" || q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		oauthError(w, http.StatusBadRequest, "invalid_request", "response_type code, state and an S256 code_challenge are required")
		return
	}
	if len(q["resource"]) != 1 || q.Get("resource") != fakeiam.ConsoleAudience {
		o.redirectError(w, r, redirect, q.Get("state"), "invalid_target", "the console requests resource="+fakeiam.ConsoleAudience+" only")
		return
	}
	o.mu.Lock()
	hint := q.Get("login_hint")
	if hint == "" {
		hint = o.session
	}
	p, ok := o.personas[hint]
	if ok {
		o.session = hint
	}
	o.mu.Unlock()
	if !ok {
		oauthError(w, http.StatusBadRequest, "invalid_request", "no persona is registered for this login_hint")
		return
	}
	auth := time.Now().Add(-time.Duration(p.AuthAgeSeconds) * time.Second)
	if q.Get("prompt") == "login" || q.Get("max_age") != "" {
		auth = time.Now()
	}
	code := randomToken()
	o.mu.Lock()
	sid, ok := o.sessions[hint]
	if !ok || q.Get("prompt") != "login" {
		sid = uuid.NewString()
		o.sessions[hint] = sid
	}
	o.codes[code] = grant{client: cl, p: p, redirectURI: redirect, challenge: q.Get("code_challenge"), nonce: q.Get("nonce"),
		sid: sid, authTime: auth, expires: time.Now().Add(codeLifetime)}
	o.mu.Unlock()
	u, _ := url.Parse(redirect)
	rq := u.Query()
	rq.Set("code", code)
	rq.Set("state", q.Get("state"))
	rq.Set("iss", o.iam.Issuer)
	u.RawQuery = rq.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// authenticated returns the client the request authenticates as.
func (o *provider) authenticated(r *http.Request) (*client, bool) {
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	cl, known := o.clients[id]
	if !known || subtle.ConstantTimeCompare([]byte(secret), cl.secret) != 1 {
		return nil, false
	}
	return cl, true
}

func (o *provider) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "bad form")
		return
	}
	cl, ok := o.authenticated(r)
	if !ok {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	var g grant
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		code := r.PostForm.Get("code")
		o.mu.Lock()
		got, ok := o.codes[code]
		delete(o.codes, code) // one use, even when the exchange fails
		o.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		switch {
		case !ok || time.Now().After(got.expires) || got.client != cl:
			oauthError(w, http.StatusBadRequest, "invalid_grant", "unknown or expired code")
			return
		case got.redirectURI != r.PostForm.Get("redirect_uri"):
			oauthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri does not match")
			return
		case base64.RawURLEncoding.EncodeToString(sum[:]) != got.challenge:
			oauthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
			return
		}
		g = got
	case "refresh_token":
		rt := r.PostForm.Get("refresh_token")
		o.mu.Lock()
		got, ok := o.refresh[rt]
		delete(o.refresh, rt) // rotation
		o.mu.Unlock()
		if !ok || got.client != cl {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "unknown refresh token")
			return
		}
		g = got
		g.nonce = ""
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "authorization_code or refresh_token")
		return
	}
	rt := randomToken()
	o.mu.Lock()
	o.refresh[rt] = g
	o.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": o.accessToken(g.client, g.p, g.authTime, g.sid), "id_token": o.idToken(g),
		"refresh_token": rt, "token_type": "Bearer", "expires_in": int(tokenTTL.Seconds()),
		"scope": "openid profile email offline_access",
	})
}

// accessToken is a console token in the persona's context: aud exactly
// the console audience, azp the client; a tid in tenant context only.
func (o *provider) accessToken(cl *client, p persona, authTime time.Time, sid string) string {
	if p.Platform {
		return o.iam.PlatformToken(fakeiam.PlatformUser{Subject: p.Subject, ACR: p.ACR, AuthAge: max(time.Since(authTime), time.Second),
			ClientID: cl.id, Email: p.Email, Extra: map[string]any{"sid": sid}})
	}
	return o.iam.UserToken(fakeiam.User{Subject: p.Subject, Tenant: p.Tenant, Org: p.Org, ACR: p.ACR,
		AuthAge: max(time.Since(authTime), time.Second), ClientID: cl.id, Audience: fakeiam.ConsoleAudience,
		Extra: map[string]any{"sid": sid, "email": p.Email}})
}

func (o *provider) idToken(g grant) string {
	now := time.Now()
	acr := g.p.ACR
	if acr == "" {
		acr = "urn:iam:acr:mfa"
	}
	claims := map[string]any{
		"iss": o.iam.Issuer, "sub": g.p.Subject, "aud": g.client.id, "azp": g.client.id, "iat": now.Unix(), "exp": now.Add(tokenTTL).Unix(),
		"auth_time": g.authTime.Unix(), "acr": acr, "amr": []string{"pwd", "otp"}, "sid": g.sid,
		"email": g.p.Email, "email_verified": true, "name": g.p.Name,
	}
	if !g.p.Platform {
		claims["tid"] = g.p.Tenant
	}
	if g.p.Org != "" {
		claims["org_id"] = g.p.Org
	}
	if g.nonce != "" {
		claims["nonce"] = g.nonce
	}
	return o.iam.Sign(o.iam.Keys[0], "JWT", claims)
}

// bearer verifies a token this IAM signed and returns its claims.
func (o *provider) bearer(r *http.Request) (map[string]any, error) {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return nil, errors.New("no bearer token")
	}
	jws, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.PS256, jose.ES256})
	if err != nil {
		return nil, err
	}
	for _, k := range o.iam.Keys {
		payload, err := jws.Verify(k.Signer.Public())
		if err != nil {
			continue
		}
		var claims map[string]any
		if err := json.Unmarshal(payload, &claims); err != nil {
			return nil, err
		}
		if exp, _ := claims["exp"].(float64); int64(exp) < time.Now().Unix() {
			return nil, errors.New("token expired")
		}
		return claims, nil
	}
	return nil, errors.New("signature does not verify")
}

func (o *provider) personaOf(claims map[string]any) (persona, bool) {
	sub, _ := claims["sub"].(string)
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, p := range o.personas {
		if p.Subject == sub {
			return p, true
		}
	}
	return persona{}, false
}

// userinfo refuses a console token: its aud is the MailOS API alone, not
// the IAM (IAM ADR 0001 D10 item 5, AT-50).
func (o *provider) userinfo(w http.ResponseWriter, r *http.Request) {
	o.iamAPI(w, r)
}

// iamAPI answers the IAM's own APIs as the IAM does for a token whose aud
// does not name the issuer: 401 invalid_token (RFC 6750 §3).
func (o *provider) iamAPI(w http.ResponseWriter, r *http.Request) {
	claims, err := o.bearer(r)
	if err == nil {
		aud, _ := claims["aud"].(string)
		list, _ := claims["aud"].([]any)
		if aud == o.iam.Issuer || slices.Contains(list, any(o.iam.Issuer)) {
			err = errors.New("this fake IAM serves no API")
		} else {
			err = errors.New("the token's audience is not the IAM")
		}
	}
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	oauthError(w, http.StatusUnauthorized, "invalid_token", err.Error())
}

func (o *provider) logout(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("post_logout_redirect_uri")
	if !slices.ContainsFunc(o.clientList(), func(c *client) bool { return slices.Contains(c.logoutURIs, target) }) {
		oauthError(w, http.StatusBadRequest, "invalid_request", "post_logout_redirect_uri is not registered")
		return
	}
	// RP-initiated logout ends the browser's IdP session: the next
	// authorization without a login_hint signs nobody in.
	o.mu.Lock()
	o.session = ""
	o.mu.Unlock()
	http.Redirect(w, r, target, http.StatusFound)
}

func (o *provider) frontchannelLogout(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("return_to")
	if !strings.HasPrefix(next, o.iam.Issuer+"/oauth/logout?") {
		oauthError(w, http.StatusBadRequest, "invalid_request", "return_to is not this IAM's end-session endpoint")
		return
	}
	o.mu.Lock()
	o.session = ""
	o.mu.Unlock()
	http.Redirect(w, r, next, http.StatusFound)
}

func (o *provider) clientList() []*client {
	out := make([]*client, 0, len(o.clients))
	for _, c := range o.clients {
		out = append(out, c)
	}
	return out
}

func randomToken() string {
	return strings.ReplaceAll(uuid.NewString()+uuid.NewString(), "-", "")
}
