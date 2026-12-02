package handler

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/razatechofficial/mail-os/domain/access"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeacs"
	"github.com/razatechofficial/mail-os/transport/http/middleware"
)

// The deployment's encryption keys are not on the tenant API: no tenant
// role reaches a key route (ADR 0001 §3.9, plan 0.18).
func TestNoKeyRoutesOnTheTenantAPI(t *testing.T) {
	routes := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/keys/encryption"},
		{http.MethodPost, "/api/v1/keys/encryption/provider/rotate"},
		{http.MethodGet, "/api/v1/keys/kek"},
		{http.MethodPost, "/api/v1/keys/kek/rotate"},
	}
	r := engine(t, NewTenantHandler(nil, nil), []workspacerole.Role{workspacerole.Admin}, 0, access.ACRMFA)
	for _, rt := range routes {
		if w := do(r, rt.method, rt.path, nil); w.Code != http.StatusNotFound {
			t.Errorf("%s %s = %d, want 404", rt.method, rt.path, w.Code)
		}
	}
}

// GET /me answers the caller's capabilities from ACS and the roles they
// amount to (DEC-23), never the token's roles; ACS down is 503.
func TestMeCapabilities(t *testing.T) {
	r := engine(t, NewTenantHandler(nil, nil), []workspacerole.Role{workspacerole.TemplateEditor}, 0, access.ACRMFA)
	w := do(r, http.MethodGet, "/api/v1/me", nil)
	var body struct {
		Data struct {
			Capabilities []workspacerole.Permission `json:"capabilities"`
			Relations    []workspacerole.Role       `json:"relations"`
			Roles        any                        `json:"roles"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusOK {
		t.Fatalf("me: %d %s", w.Code, w.Body)
	}
	caps := body.Data.Capabilities
	if !slices.Contains(caps, workspacerole.TemplatesEdit) || !slices.Contains(caps, workspacerole.TemplatesRead) ||
		slices.Contains(caps, workspacerole.TemplatesPublish) || slices.Contains(caps, workspacerole.ManageRoles) {
		t.Fatalf("capabilities %v", caps)
	}
	if !slices.Equal(body.Data.Relations, []workspacerole.Role{workspacerole.TemplateEditor, workspacerole.Viewer}) || body.Data.Roles != nil {
		t.Fatalf("relations %v roles %v", body.Data.Relations, body.Data.Roles)
	}

	gin.SetMode(gin.TestMode)
	down := gin.New()
	api := down.Group("/api/v1", func(c *gin.Context) {
		p := access.Principal{Kind: access.KindUser, Subject: "0192f0c4-0000-7000-8000-0000000000aa", TenantID: testTenant, ACR: access.ACRMFA, AuthTime: time.Now()}
		c.Request = c.Request.WithContext(access.WithPrincipal(c.Request.Context(), p))
	})
	NewTenantHandler(nil, nil).Mount(api, middleware.Guard{Workspace: &fakeacs.Static{Err: acs.ErrUnavailable}})
	if w := do(down, http.MethodGet, "/api/v1/me", nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("ACS down: %d %s", w.Code, w.Body)
	}
}
