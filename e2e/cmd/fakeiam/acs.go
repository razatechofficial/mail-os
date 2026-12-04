//go:build e2e

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// acsBridge plays the IAM's part of the tenant plane in the e2e stack
// (-acs-control): for each workspace a user token or OIDC persona names, it
// binds MailOS there, enables it (product_enablement of the Console
// application) and makes the person a member, through the fake ACS's
// control endpoint, as the IAM's enablement and membership writers do. As
// a test fixture it also sets the person's MailOS roles in ACS when the
// request names them (roles is not null): in production MailOS's own
// role-assignment API writes them, and tokens never carry them.
type acsBridge struct {
	control string // http://host:port of the fake ACS's control endpoint
	product string // the Console application
	client  *http.Client
}

func newACSBridge(control, product string) *acsBridge {
	if control == "" {
		return nil
	}
	return &acsBridge{control: strings.TrimRight(control, "/"), product: product, client: &http.Client{Timeout: 5 * time.Second}}
}

func (b *acsBridge) op(body map[string]any) error {
	raw, _ := json.Marshal(body)
	resp, err := b.client.Post(b.control+"/core", "application/json", bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("fake ACS control: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("fake ACS control %v: HTTP %d", body["op"], resp.StatusCode)
	}
	return nil
}

// person makes sub a member of tenant (tenantRole owner, admin or member;
// "" is member) in a workspace MailOS is bound and enabled in, and, when
// roles is not nil, gives them exactly roles (mailos_* or bare names;
// others are ignored).
func (b *acsBridge) person(tenant, sub, tenantRole string, roles []string) error {
	if b == nil || tenant == "" || sub == "" {
		return nil
	}
	if tenantRole == "" {
		tenantRole = "member"
	}
	ops := []map[string]any{
		{"op": "bind", "tenant": tenant},
		{"op": "enable", "tenant": tenant, "product": b.product},
		{"op": "member", "tenant": tenant, "user": sub, "role": tenantRole},
	}
	if roles != nil {
		ops = append(ops, map[string]any{"op": "roles", "tenant": tenant, "user": sub, "roles": roles})
	}
	for _, op := range ops {
		if err := b.op(op); err != nil {
			return err
		}
	}
	return nil
}
