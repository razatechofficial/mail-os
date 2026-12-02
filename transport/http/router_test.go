package http

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/razatechofficial/mail-os/config"
	"github.com/razatechofficial/mail-os/domain/access"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/jwt"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeacs"
	"github.com/razatechofficial/mail-os/pkg/logger"
	"github.com/razatechofficial/mail-os/transport/http/handler"
	"github.com/razatechofficial/mail-os/transport/http/middleware"
	"github.com/razatechofficial/mail-os/transport/http/response"
)

// contextVerifier stands in for the JWT verifier: "tenant" is a console
// token in a workspace's context, "platform" the same client's token in
// platform context; each is ErrWrongContext on the other API, as the real
// verifier answers. Every other token is invalid.
type contextVerifier struct{}

var errRefused = fmt.Errorf("%w: refused", jwt.ErrInvalid)

func (contextVerifier) Principal(_ context.Context, raw string) (access.Principal, error) {
	switch raw {
	case "tenant":
		return access.Principal{Kind: access.KindUser, Console: true, Subject: "u", TenantID: "6f1c3c3e-6a38-4a8f-9a59-2b9d3b6a8a10",
			ACR: access.ACRMFA, AuthTime: time.Now()}, nil
	case "platform":
		return access.Principal{}, jwt.ErrWrongContext
	}
	return access.Principal{}, errRefused
}

func (contextVerifier) PlatformPrincipal(_ context.Context, raw string) (access.Principal, error) {
	switch raw {
	case "platform":
		return access.Principal{Kind: access.KindPlatform, Console: true, Subject: "0d6f3a7e-5b1c-4c55-9f61-2f8f1c9b6a11", ClientID: "pc",
			ACR: access.PlatformACR, AuthTime: time.Now()}, nil
	case "tenant":
		return access.Principal{}, jwt.ErrWrongContext
	}
	return access.Principal{}, errRefused
}

type okTenants struct{}

func (okTenants) Ensure(context.Context, string) error { return nil }

// allPlatformRoutes is every platform route set with empty services.
func allPlatformRoutes() []PlatformRoutes {
	return []PlatformRoutes{handler.NewPlatformHandler(nil, nil)}
}

// allPublicRoutes are the unauthenticated route sets the tests mount.
func allPublicRoutes() []PublicRoutes {
	return []PublicRoutes{handler.NewPlatformRolesHandler(nil)}
}

func planesRouter(t *testing.T) *gin.Engine {
	t.Helper()
	_ = logger.InitSimple("fatal", "console")
	v := contextVerifier{}
	return NewRouter(&config.Config{}, Deps{
		Auth:         &middleware.Auth{Verifier: v, Tenants: okTenants{}},
		Guard:        middleware.Guard{Workspace: fakeacs.Holding(workspacerole.Admin)},
		PlatformAuth: &middleware.PlatformAuth{Verifier: v, SignIn: access.PlatformSignIn{ClientIDs: []string{"pc"}}},
		Platform:     allPlatformRoutes(),
		Public:       allPublicRoutes(),
	}, allRoutes()...)
}

// answer is the status and the error body without its request ID.
func answer(r *gin.Engine, method, path, token string) (int, string) {
	concrete := ginParam.ReplaceAllString(path, "00000000-0000-0000-0000-000000000001")
	req := httptest.NewRequest(method, concrete, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var body struct {
		Success bool            `json:"success"`
		Error   *response.Error `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	out, _ := json.Marshal(body)
	return w.Code, string(out)
}

// Every authenticated route is in exactly one group, and a console token
// is accepted only in its own context's group (IAM ADR 0001 D8, D12 step
// 2): on an /api/v1 route a platform-context token is 404 (AT-10), on an
// /api/platform/v1 route a tenant-context token is 404 (AT-06), each with
// the body of a path that does not exist; an invalid token is 401 on both
// and the only unauthenticated route under the platform prefix is the
// IAM's attestation delivery.
func TestEachRouteInExactlyOneContext(t *testing.T) {
	r := planesRouter(t)
	unknownStatus, unknown := answer(r, http.MethodGet, "/api/v1/no-such-path", "tenant")
	if unknownStatus != http.StatusNotFound || !strings.Contains(unknown, "NOT_FOUND") {
		t.Fatalf("an unknown path: %d %s", unknownStatus, unknown)
	}
	if st, body := answer(r, http.MethodGet, "/no-such-path", ""); st != http.StatusNotFound || body != unknown {
		t.Fatalf("an unknown path outside the groups: %d %s", st, body)
	}
	isUnknown := func(st int, body string) bool { return st == http.StatusNotFound && body == unknown }
	var tenant, platform int
	for _, rt := range r.Routes() {
		tSt, tBody := answer(r, rt.Method, rt.Path, "tenant")
		pSt, pBody := answer(r, rt.Method, rt.Path, "platform")
		aSt, _ := answer(r, rt.Method, rt.Path, "")
		bSt, _ := answer(r, rt.Method, rt.Path, "forged")
		switch {
		case rt.Path == handler.RoleAttestationsPath:
			if aSt == http.StatusUnauthorized {
				t.Errorf("%s %s needs a bearer token", rt.Method, rt.Path)
			}
		case rt.Path == TenantPrefix+"/openapi.json":
		case strings.HasPrefix(rt.Path, TenantPrefix+"/"):
			tenant++
			if tSt == http.StatusUnauthorized || isUnknown(tSt, tBody) || !isUnknown(pSt, pBody) ||
				aSt != http.StatusUnauthorized || bSt != http.StatusUnauthorized {
				t.Errorf("tenant route %s %s: tenant %d platform %d %s anonymous %d forged %d", rt.Method, rt.Path, tSt, pSt, pBody, aSt, bSt)
			}
		case strings.HasPrefix(rt.Path, PlatformPrefix+"/"):
			platform++
			if pSt == http.StatusUnauthorized || isUnknown(pSt, pBody) || !isUnknown(tSt, tBody) ||
				aSt != http.StatusUnauthorized || bSt != http.StatusUnauthorized {
				t.Errorf("platform route %s %s: platform %d tenant %d %s anonymous %d forged %d", rt.Method, rt.Path, pSt, tSt, tBody, aSt, bSt)
			}
		default:
			if aSt == http.StatusUnauthorized {
				t.Errorf("route %s %s is authenticated outside both groups", rt.Method, rt.Path)
			}
		}
	}
	if tenant < 50 || platform != 5 {
		t.Fatalf("mounted %d tenant and %d platform routes", tenant, platform)
	}
}
