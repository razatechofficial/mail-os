// Package handler holds the gRPC service implementations.
package handler

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "github.com/razatechofficial/mail-os/api/proto/v1"
	appmsg "github.com/razatechofficial/mail-os/application/message"
	"github.com/razatechofficial/mail-os/domain/access"
	domainmsg "github.com/razatechofficial/mail-os/domain/message"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
	"github.com/razatechofficial/mail-os/pkg/metrics"
	"github.com/razatechofficial/mail-os/pkg/pagination"
	grpctransport "github.com/razatechofficial/mail-os/transport/grpc"
)

// TenantEnsurer provisions a user's tenant on first use.
type TenantEnsurer interface {
	Ensure(ctx context.Context, tenantID string) error
}

// EventDispatcher accepts a service's domain event (the events slice).
type EventDispatcher interface {
	DispatchEvent(context.Context, *v1.DispatchEventRequest) (*v1.DispatchEventResponse, error)
}

// Workspace decides a console user's permissions in their workspace: ACS,
// module v2 (acs.Workspace), as the HTTP guard does.
type Workspace interface {
	DecideEach(ctx context.Context, tenant, subject string, perms []workspacerole.Permission) ([]bool, error)
}

// MailService is v1.MailService. Sends and reads are for console users
// with the matching MailOS permission in ACS; services publish events
// through DispatchEvent, which Events handles.
type MailService struct {
	v1.UnimplementedMailServiceServer
	Messages *appmsg.Service
	Tenants  TenantEnsurer
	// Workspace is ACS's tenant plane; without it every user call is
	// Unavailable (nothing falls back to roles in the token).
	Workspace Workspace
	// Operations is the operation table (zero: access.DefaultOperations).
	Operations access.Operations
	// Events handles DispatchEvent; nil answers Unimplemented.
	Events EventDispatcher
	// Now is the clock (tests).
	Now func() time.Time
}

var _ v1.MailServiceServer = (*MailService)(nil)

// user returns the calling console user once ACS allows perm in their
// workspace (the token's tid), in the HTTP guard's order: not enabled or
// not a member NotFound, ACS unable to answer Unavailable, no permission
// PermissionDenied naming none, then the operation table
// (Unauthenticated insufficient_user_authentication: gRPC has no RFC 9470
// challenge), then the tenant is provisioned.
func (s *MailService) user(ctx context.Context, perm access.Permission) (access.Principal, error) {
	p, ok := access.FromContext(ctx)
	switch {
	case !ok:
		return p, status.Error(codes.Unauthenticated, "missing bearer token")
	case p.IsService():
		return p, status.Error(codes.PermissionDenied, "services publish events with DispatchEvent")
	case p.Kind != access.KindUser || p.SelfService:
		return p, status.Error(codes.PermissionDenied, "Your MailOS role does not allow this action")
	case s.Workspace == nil:
		return p, status.Error(codes.Unavailable, "the authorization service is unavailable; try again shortly")
	}
	got, err := s.Workspace.DecideEach(ctx, p.TenantID, p.Subject, []workspacerole.Permission{workspacerole.Of(perm)})
	if err != nil {
		metrics.ACSWorkspaceRefusal(acs.RefusalOf(err))
	}
	switch {
	case errors.Is(err, acs.ErrNotEnabled), errors.Is(err, acs.ErrNotBound), errors.Is(err, acs.ErrSubjectNotInTenant):
		return p, status.Error(codes.NotFound, "not found")
	case err != nil:
		return p, status.Error(codes.Unavailable, "the authorization service is unavailable; try again shortly")
	case !got[0]:
		return p, status.Error(codes.PermissionDenied, "Your MailOS role does not allow this action")
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	if err := s.Operations.Assure(p, access.ClassOf(perm), now); err != nil {
		var ae *access.AssuranceError
		if errors.As(err, &ae) {
			return p, status.Error(codes.Unauthenticated, "insufficient_user_authentication: "+err.Error())
		}
		return p, status.Error(codes.PermissionDenied, err.Error())
	}
	if s.Tenants != nil {
		if err := s.Tenants.Ensure(ctx, p.TenantID); err != nil {
			return p, grpctransport.Status(err)
		}
	}
	return p, nil
}

func sendInput(tenantID string, r *v1.SendEmailRequest) appmsg.SendInput {
	var data map[string]any
	if len(r.GetTemplateVars()) > 0 {
		data = make(map[string]any, len(r.GetTemplateVars()))
		for k, v := range r.GetTemplateVars() {
			data[k] = v
		}
	}
	return appmsg.SendInput{TenantID: tenantID, FromName: r.GetFromName(), FromEmail: r.GetFromEmail(), ToEmail: r.GetToEmail(),
		ToName: r.GetToName(), Subject: r.GetSubject(), HTML: r.GetHtmlBody(), Text: r.GetTextBody(), TemplateSlug: r.GetTemplateSlug(),
		TemplateData: data, Tags: r.GetTags(), Priority: int(r.GetPriority()), IdempotencyKey: r.GetIdempotencyKey(),
		Attachments: attachments(r.GetAttachments())}
}

// attachments maps the request's files onto the message's; the send
// checks them against the limits and scans them as it does for the HTTP
// API and the SMTP relay.
func attachments(list []*v1.Attachment) []domainmsg.Attachment {
	if len(list) == 0 {
		return nil
	}
	out := make([]domainmsg.Attachment, len(list))
	for i, a := range list {
		out[i] = domainmsg.Attachment{Filename: a.GetFilename(), ContentType: a.GetContentType(), ContentID: a.GetContentId(),
			Inline: a.GetInline(), Data: a.GetContent()}
	}
	return out
}

// SendEmail queues one message (messages:operate).
func (s *MailService) SendEmail(ctx context.Context, r *v1.SendEmailRequest) (*v1.SendEmailResponse, error) {
	p, err := s.user(ctx, access.PermMessagesOperate)
	if err != nil {
		return nil, err
	}
	res, err := s.Messages.Send(ctx, sendInput(p.TenantID, r))
	if err != nil {
		return nil, grpctransport.Status(err)
	}
	return &v1.SendEmailResponse{MessageId: res.MessageID, Status: res.Status}, nil
}

// BatchSend queues up to 100 messages (messages:operate).
func (s *MailService) BatchSend(ctx context.Context, r *v1.BatchSendRequest) (*v1.BatchSendResponse, error) {
	p, err := s.user(ctx, access.PermMessagesOperate)
	if err != nil {
		return nil, err
	}
	in := make([]appmsg.SendInput, len(r.GetMessages()))
	for i, m := range r.GetMessages() {
		in[i] = sendInput(p.TenantID, m)
	}
	res, err := s.Messages.Batch(ctx, p.TenantID, in)
	if err != nil {
		return nil, grpctransport.Status(err)
	}
	out := &v1.BatchSendResponse{SuccessCount: int32(res.SuccessCount), FailCount: int32(res.FailCount)}
	for _, item := range res.Results {
		out.Results = append(out.Results, &v1.SendEmailResponse{MessageId: item.MessageID, Status: item.Status})
	}
	return out, nil
}

func messageOf(v appmsg.View) *v1.Message {
	m := v.Message
	return &v1.Message{Id: m.ID, OrgId: m.OrgID, FromName: m.FromName, FromEmail: m.FromEmail, ToEmail: m.ToEmail, ToName: m.ToName,
		Subject: m.Subject, Type: string(m.Type), Status: string(m.Status), Priority: int32(m.Priority), Tags: m.Tags,
		CreatedAt: m.CreatedAt.UTC().Format(time.RFC3339), UpdatedAt: m.UpdatedAt.UTC().Format(time.RFC3339)}
}

// GetMessage returns one message without its body (messages:read).
func (s *MailService) GetMessage(ctx context.Context, r *v1.GetMessageRequest) (*v1.Message, error) {
	p, err := s.user(ctx, access.PermMessagesRead)
	if err != nil {
		return nil, err
	}
	v, err := s.Messages.Get(ctx, p.TenantID, r.GetId())
	if err != nil {
		return nil, grpctransport.Status(err)
	}
	return messageOf(v), nil
}

// ListMessages returns a page of messages (messages:read).
func (s *MailService) ListMessages(ctx context.Context, r *v1.ListMessagesRequest) (*v1.ListMessagesResponse, error) {
	p, err := s.user(ctx, access.PermMessagesRead)
	if err != nil {
		return nil, err
	}
	pg := pagination.NewParams(int(r.GetPagination().GetPage()), int(r.GetPagination().GetLimit()), "", "")
	list, total, err := s.Messages.List(ctx, appmsg.Filter{TenantID: p.TenantID, Status: r.GetStatus(), Type: r.GetType(),
		Limit: pg.Limit, Offset: pg.Offset})
	if err != nil {
		return nil, grpctransport.Status(err)
	}
	meta := pagination.NewMeta(pg, total)
	out := &v1.ListMessagesResponse{Meta: &v1.PaginationMeta{Page: int32(meta.Page), Limit: int32(meta.Limit),
		TotalItems: int32(meta.TotalItems), TotalPages: int32(meta.TotalPages)}}
	for _, v := range list {
		out.Messages = append(out.Messages, messageOf(v))
	}
	return out, nil
}

// DispatchEvent hands a service's event to the events slice.
func (s *MailService) DispatchEvent(ctx context.Context, r *v1.DispatchEventRequest) (*v1.DispatchEventResponse, error) {
	if s.Events == nil {
		return nil, status.Error(codes.Unimplemented, "event dispatch is not enabled")
	}
	return s.Events.DispatchEvent(ctx, r)
}
