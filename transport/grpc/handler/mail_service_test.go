package handler

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "github.com/razatechofficial/mail-os/api/proto/v1"
	appmsg "github.com/razatechofficial/mail-os/application/message"
	"github.com/razatechofficial/mail-os/domain/access"
	domainmsg "github.com/razatechofficial/mail-os/domain/message"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeacs"
	apperrors "github.com/razatechofficial/mail-os/pkg/errors"
)

type oneMessage struct {
	appmsg.Repository
	m domainmsg.Message
}

func (r oneMessage) Get(_ context.Context, tenantID, id string) (domainmsg.Message, error) {
	if tenantID != r.m.OrgID || id != r.m.ID {
		return domainmsg.Message{}, apperrors.NotFound("message not found")
	}
	return r.m, nil
}

func ctxAs(p access.Principal) context.Context { return access.WithPrincipal(context.Background(), p) }

// The gRPC service decides a console user's call in ACS as the HTTP guard
// does: services and spa users refused, not enabled or not a member
// NotFound, ACS down Unavailable (AT-22), no permission PermissionDenied,
// then the message's own tenant check; the token's roles mean nothing.
func TestMailServiceRefusesServicesAndMissingRoles(t *testing.T) {
	msgs := appmsg.NewService(appmsg.Deps{Repo: oneMessage{m: domainmsg.Message{ID: "m1", OrgID: "t1",
		Subject: "Code [redacted: code, 6 characters]", TemplateData: map[string]any{"code": "[redacted: code, 6 characters]"},
		SecretKeys: []string{"code"}}}}, appmsg.Config{})
	people := &fakeacs.People{}
	people.Set("t1", "viewer", workspacerole.Viewer)
	people.Set("t2", "viewer", workspacerole.Viewer)
	people.Set("t1", "norole")
	svc := &MailService{Messages: msgs, Workspace: people}
	user := func(tenant, sub string) context.Context {
		return ctxAs(access.Principal{Kind: access.KindUser, Subject: sub, TenantID: tenant})
	}
	cases := []struct {
		ctx  context.Context
		code codes.Code
	}{
		{context.Background(), codes.Unauthenticated},
		{ctxAs(access.Principal{Kind: access.KindService, ClientID: "iam"}), codes.PermissionDenied},
		{ctxAs(access.Principal{Kind: access.KindUser, Subject: "spa", TenantID: "t1", SelfService: true}), codes.PermissionDenied},
		{user("t1", "norole"), codes.PermissionDenied},
		{user("t1", "stranger"), codes.NotFound},
		{user("t2", "viewer"), codes.NotFound},
	}
	for i, c := range cases {
		if _, err := svc.GetMessage(c.ctx, &v1.GetMessageRequest{Id: "m1"}); status.Code(err) != c.code {
			t.Errorf("case %d: %v", i, err)
		}
	}
	m, err := svc.GetMessage(user("t1", "viewer"), &v1.GetMessageRequest{Id: "m1"})
	if err != nil || m.GetSubject() != "Code [redacted: code, 6 characters]" {
		t.Fatal(m, err)
	}
	if _, err := svc.SendEmail(user("t1", "viewer"), &v1.SendEmailRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatal("viewer sent mail")
	}
	down := &MailService{Messages: msgs, Workspace: &fakeacs.Static{Err: acs.ErrUnavailable}}
	if _, err := down.GetMessage(user("t1", "viewer"), &v1.GetMessageRequest{Id: "m1"}); status.Code(err) != codes.Unavailable {
		t.Fatalf("ACS down: %v", err)
	}
	// ACS's "no policy" refusal (tenant.bind pending) is NotFound, as in HTTP.
	pending := &MailService{Messages: msgs, Workspace: &fakeacs.Static{Err: &acs.RefusedError{Reason: acs.ReasonGrantDenied, Message: acs.NoPolicyMessage}}}
	if _, err := pending.GetMessage(user("t1", "viewer"), &v1.GetMessageRequest{Id: "m1"}); status.Code(err) != codes.NotFound {
		t.Fatalf("bind pending: %v", err)
	}
	none := &MailService{Messages: msgs}
	if _, err := none.GetMessage(user("t1", "viewer"), &v1.GetMessageRequest{Id: "m1"}); status.Code(err) != codes.Unavailable {
		t.Fatalf("no ACS: %v", err)
	}
	if _, err := svc.DispatchEvent(context.Background(), &v1.DispatchEventRequest{}); status.Code(err) != codes.Unimplemented {
		t.Fatal(err)
	}
}
