// Package fakeacs is a stand-in for ACS in tests: an in-memory
// implementation of the acs.v1 calls MailOS makes (Check, CheckBulk,
// ReadRelationships, WriteRelationships) for MailOS's module, with what
// ACS enforces that MailOS relies on.
//
// The platform scope (tenant selector "platform"): mailos/platform, user
// subjects only, a required expiry no more than 8 h ahead on the
// activation relations, expired relationships reaching nothing;
// permissions follow domain/platformrole's table.
//
// Tenant scopes (the tenant plane, module v2): a call in a tenant MailOS is
// not bound in is refused TENANT_MISMATCH, as ACS refuses an app that is
// not installed in the tenant, or GRANT_DENIED "the app has no policy in
// this tenant" once Install lists the tenant (its tenant.bind pending). Core subjects must be in the tenant
// (SUBJECT_NOT_IN_TENANT), for checks, writes and deletes alike (ACS
// refuses deleting a tuple whose user has left the tenant). App objects are
// qualified by their tenant, as in ACS, so one tenant never reaches
// another's. mailos/workspace permissions follow domain/workspacerole's
// table and the module's gates: a core tenant membership and the IAM's
// product_enablement of MailOS. The core facts the IAM writes (bindings,
// memberships, teams, enablements) are set with Bind, AddMember, AddTeam,
// AddTeamMember and Enable.
//
// A write with an idempotency key answers a replay with the first write's
// token and refuses the key with a different request
// (IDEMPOTENCY_KEY_REUSED). The e2e harness runs the fake as a binary
// (e2e/cmd/fakeacs).
package fakeacs

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	acsv1 "github.com/razatechofficial/mail-os/api/proto/acs/v1"
	"github.com/razatechofficial/mail-os/domain/platformrole"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
)

// MaxExpiry is the module's expiry horizon on activation relations.
const MaxExpiry = platformrole.MaxActivationCeiling

// Platform is the platform scope's tenant selector.
const Platform = "platform"

// ACS reasons the fake answers.
const (
	ReasonTenantMismatch     = "TENANT_MISMATCH"
	ReasonSubjectNotInTenant = "SUBJECT_NOT_IN_TENANT"
	ReasonSubjectNotPlatform = "SUBJECT_NOT_PLATFORM"
	ReasonIdempotencyReused  = "IDEMPOTENCY_KEY_REUSED"
)

// Tenant roles: tenant#owner, #admin and #member (each is
// tenant#membership; owner and admin are tenant#manage_products).
const (
	Owner  = "owner"
	Admin  = "admin"
	Member = "member"
)

type rel struct {
	scope, resource, relation, subjectType, subjectID, subjectRel string
	expires                                                       time.Time
}

// qualified is the resource as ACS stores it: platform objects as they
// are, a tenant's app objects behind the tenant qualifier.
func (r rel) qualified() string {
	if r.scope == Platform {
		return r.resource
	}
	typ, id, _ := strings.Cut(r.resource, ":")
	return typ + ":" + r.scope + "/" + id
}

func (r rel) subject() string {
	s := r.subjectType + ":" + r.subjectID
	if r.subjectRel != "" {
		s += "#" + r.subjectRel
	}
	return s
}

func (r rel) key() string { return r.qualified() + "#" + r.relation + "@" + r.subject() }

type enablement struct {
	tenant  string
	enabled bool
}

type idempotent struct {
	hash  [32]byte
	token string
}

// ACS is the fake. Its zero value is not usable; call New.
type ACS struct {
	acsv1.UnimplementedAuthorizationServiceServer
	acsv1.UnimplementedRelationshipServiceServer

	// Now is the clock expiry is judged by.
	Now func() time.Time
	// Authenticate, when set, checks each call's bearer token.
	Authenticate func(ctx context.Context, token string) error
	// NoRefusalClass answers an unbound tenant's GRANT_DENIED by its
	// message alone, as an ACS release before the refusal class does.
	NoRefusalClass bool

	mu          sync.Mutex
	rels        map[string]rel
	unavailable bool
	downIn      map[string]bool // scopes answering UNAVAILABLE
	calls       []string
	fresh       []string
	revision    int
	keys        map[string]idempotent

	bound       map[string]bool
	installed   map[string]bool
	members     map[string]map[string]string // tenant → user → owner|admin|member
	teams       map[string]string            // team → tenant
	teamMembers map[string]map[string]bool   // team → users
	enablements map[string]enablement        // product_enablement ID → state
}

// New returns an empty fake.
func New() *ACS {
	return &ACS{Now: time.Now, rels: map[string]rel{}, keys: map[string]idempotent{}, bound: map[string]bool{},
		installed: map[string]bool{}, members: map[string]map[string]string{}, teams: map[string]string{}, teamMembers: map[string]map[string]bool{},
		enablements: map[string]enablement{}}
}

// note records the ZedToken a read asked to be at least as fresh as ("" for
// minimize_latency). The fake always answers from its newest data.
func (a *ACS) note(c *acsv1.Consistency) {
	a.mu.Lock()
	a.fresh = append(a.fresh, c.GetAtLeastAsFresh().GetToken())
	a.mu.Unlock()
}

// Freshness lists, per Check, CheckBulk and ReadRelationships call, the
// token it asked to be at least as fresh as ("" when none).
func (a *ACS) Freshness() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.fresh...)
}

// SetUnavailable makes every call answer UNAVAILABLE (ACS down).
func (a *ACS) SetUnavailable(down bool) {
	a.mu.Lock()
	a.unavailable = down
	a.mu.Unlock()
}

// SetUnavailableIn makes every call in scope (a tenant, or "platform")
// answer UNAVAILABLE, and only there: ACS down for one workspace's calls,
// while e2e packages share the fake.
func (a *ACS) SetUnavailableIn(scope string, down bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.downIn == nil {
		a.downIn = map[string]bool{}
	}
	a.downIn[scope] = down
}

// Calls lists the calls made, as "Method tenant".
func (a *ACS) Calls() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.calls...)
}

// Relationships lists the stored relationships as
// "resource#relation@type:id[#rel][expiration:RFC3339]", sorted; a
// tenant's app objects carry ACS's tenant qualifier
// (mailos/workspace:<tenant>/<id>).
func (a *ACS) Relationships() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, r := range a.rels {
		s := r.key()
		if !r.expires.IsZero() {
			s += "[expiration:" + r.expires.UTC().Format(time.RFC3339) + "]"
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Bind binds MailOS in tenant (registry change tenant.bind); Unbind
// removes the binding.
func (a *ACS) Bind(tenant string)   { a.setBound(tenant, true) }
func (a *ACS) Unbind(tenant string) { a.setBound(tenant, false) }

// Install lists tenant for MailOS without binding it, as the IAM does
// before it proposes the tenant.bind: calls there are refused GRANT_DENIED
// until Bind.
func (a *ACS) Install(tenant string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.installed[tenant] = true
}

func (a *ACS) setBound(tenant string, on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if on {
		a.bound[tenant] = true
	} else {
		delete(a.bound, tenant)
	}
}

// AddMember makes user a member of tenant as role (Owner, Admin or
// Member); RemoveMember ends the membership.
func (a *ACS) AddMember(tenant, user, role string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.members[tenant] == nil {
		a.members[tenant] = map[string]string{}
	}
	a.members[tenant][user] = role
}

func (a *ACS) RemoveMember(tenant, user string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.members[tenant], user)
}

// AddTeam creates team in tenant (through an organization of it).
func (a *ACS) AddTeam(team, tenant string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.teams[team] = tenant
}

// AddTeamMember and RemoveTeamMember change team#member.
func (a *ACS) AddTeamMember(team, user string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.teamMembers[team] == nil {
		a.teamMembers[team] = map[string]bool{}
	}
	a.teamMembers[team][user] = true
}

func (a *ACS) RemoveTeamMember(team, user string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.teamMembers[team], user)
}

// Enable writes the IAM's product_enablement:<tenant>_<product> (its
// tenant and enabled@user:*); Disable deletes the object.
func (a *ACS) Enable(tenant, product string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.enablements[workspacerole.EnablementID(tenant, product)] = enablement{tenant: tenant, enabled: true}
}

func (a *ACS) Disable(tenant, product string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.enablements, workspacerole.EnablementID(tenant, product))
}

// SetRoles makes user's direct roles on mailos/workspace:<tenant> exactly
// roles (no expiry), as MailOS's role-assignment API would leave them;
// team grants are untouched. Test setup only: it skips the gRPC checks.
func (a *ACS) SetRoles(tenant, user string, roles ...workspacerole.Role) {
	a.mu.Lock()
	defer a.mu.Unlock()
	res := workspacerole.ObjectType + ":" + tenant
	for _, r := range workspacerole.Roles {
		x := rel{scope: tenant, resource: res, relation: r.Relation(), subjectType: workspacerole.UserType, subjectID: user}
		if slices.Contains(roles, r) {
			a.rels[x.key()] = x
		} else {
			delete(a.rels, x.key())
		}
	}
	a.revision++
}

// Register serves the fake on s.
func (a *ACS) Register(s *grpc.Server) {
	acsv1.RegisterAuthorizationServiceServer(s, a)
	acsv1.RegisterRelationshipServiceServer(s, a)
}

// Dial serves the fake in memory for the test and returns a connection.
func Dial(t testing.TB) (*ACS, *grpc.ClientConn) {
	t.Helper()
	a := New()
	lis := bufconn.Listen(1 << 20)
	s := grpc.NewServer()
	a.Register(s)
	go func() { _ = s.Serve(lis) }()
	conn, err := grpc.NewClient("passthrough:///fakeacs",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(); s.Stop() })
	return a, conn
}

func refuse(code codes.Code, reason, format string, args ...any) error {
	st, _ := status.New(code, fmt.Sprintf(format, args...)).WithDetails(&errdetails.ErrorInfo{Domain: "acs", Reason: reason})
	return st.Err()
}

// enter records the call and applies authentication, availability and the
// scope: MailOS's own types, in the platform scope or a tenant MailOS is
// bound in.
func (a *ACS) enter(ctx context.Context, method string, tenant *acsv1.TenantSelector, resourceType string) (string, error) {
	scope := tenant.GetTenantId()
	a.mu.Lock()
	a.calls = append(a.calls, method+" "+scope)
	down, bound, installed, legacy := a.unavailable || a.downIn[scope], a.bound[scope], a.installed[scope], a.NoRefusalClass
	a.mu.Unlock()
	if down {
		return "", status.Error(codes.Unavailable, "fake ACS is down")
	}
	if a.Authenticate != nil {
		md, _ := metadata.FromIncomingContext(ctx)
		var tok string
		if v := md.Get("authorization"); len(v) == 1 {
			tok, _ = strings.CutPrefix(v[0], "Bearer ")
		}
		if err := a.Authenticate(ctx, tok); err != nil {
			return "", status.Error(codes.Unauthenticated, err.Error())
		}
	}
	if !strings.HasPrefix(resourceType, "mailos/") {
		return "", refuse(codes.PermissionDenied, "GRANT_DENIED", "%s is not the app's own type", resourceType)
	}
	switch {
	case scope == Platform, bound:
	case installed:
		if legacy {
			return "", refuse(codes.PermissionDenied, "GRANT_DENIED", "the app has no policy in this tenant")
		}
		st, _ := status.New(codes.PermissionDenied, "the app has no policy in this tenant").WithDetails(&errdetails.ErrorInfo{
			Domain: "acs", Reason: "GRANT_DENIED", Metadata: map[string]string{"refusal": "no_policy_in_tenant"}})
		return "", st.Err()
	default:
		return "", refuse(codes.PermissionDenied, ReasonTenantMismatch, "the app is not installed in tenant %q", scope)
	}
	return scope, nil
}

// inTenant reports whether a core subject is in tenant (caller holds mu).
func (a *ACS) inTenant(tenant, typ, id, subRel string) bool {
	switch typ {
	case workspacerole.UserType:
		return a.members[tenant][id] != "" && subRel == ""
	case workspacerole.TeamType:
		return a.teams[id] == tenant
	case workspacerole.TenantType:
		return id == tenant && subRel == ""
	case workspacerole.EnablementType:
		e, ok := a.enablements[id]
		return ok && e.tenant == tenant && subRel == ""
	}
	return false
}

// subjectOK applies the scope's subject rule to a check's subject.
func (a *ACS) subjectOK(scope string, s *acsv1.SubjectRef) error {
	typ, id := s.GetObject().GetObjectType(), s.GetObject().GetObjectId()
	if scope == Platform {
		if typ != workspacerole.UserType || s.GetOptionalRelation() != "" || id == "" || id == "*" {
			return refuse(codes.PermissionDenied, ReasonSubjectNotPlatform, "only platform users are subjects in the platform scope")
		}
		return nil
	}
	a.mu.Lock()
	ok := a.inTenant(scope, typ, id, s.GetOptionalRelation())
	a.mu.Unlock()
	if !ok {
		return refuse(codes.PermissionDenied, ReasonSubjectNotInTenant, "the subject is not in the app's tenant")
	}
	return nil
}

// holds reports whether the subject holds relation on resource now
// (caller holds mu).
func (a *ACS) holds(scope, resource, relation, subjectType, subjectID, subjectRel string, now time.Time) bool {
	r, ok := a.rels[rel{scope: scope, resource: resource, relation: relation, subjectType: subjectType, subjectID: subjectID, subjectRel: subjectRel}.key()]
	return ok && (r.expires.IsZero() || now.Before(r.expires))
}

// related lists the subjects of resource#relation (caller holds mu).
func (a *ACS) related(scope, resource, relation string) []rel {
	var out []rel
	for _, r := range a.rels {
		if r.scope == scope && r.resource == resource && r.relation == relation {
			out = append(out, r)
		}
	}
	return out
}

// holdsRole reports whether user holds role on a workspace, directly or as
// a member of a team holding it (caller holds mu).
func (a *ACS) holdsRole(scope, resource, role, user string, now time.Time) bool {
	if a.holds(scope, resource, role, workspacerole.UserType, user, "", now) {
		return true
	}
	for _, r := range a.related(scope, resource, role) {
		if r.subjectType == workspacerole.TeamType && r.subjectRel == workspacerole.TeamMemberRole && a.teamMembers[r.subjectID][user] {
			return true
		}
	}
	return false
}

// workspace decides a mailos/workspace permission as the module does
// (caller holds mu).
func (a *ACS) workspace(scope, resource, perm, subjectType, user string, now time.Time) bool {
	if subjectType != workspacerole.UserType {
		return false
	}
	enabled := false
	for _, r := range a.related(scope, resource, workspacerole.EnablementRelation) {
		if e, ok := a.enablements[r.subjectID]; ok && e.enabled {
			enabled = true
		}
	}
	tenantRole := ""
	for _, r := range a.related(scope, resource, workspacerole.TenantRelation) {
		if role := a.members[r.subjectID][user]; role != "" {
			tenantRole = role
		}
	}
	in := enabled && tenantRole != ""
	switch workspacerole.Permission(perm) {
	case workspacerole.Enabled:
		return enabled
	case workspacerole.InWorkspace:
		return in
	case workspacerole.ManageRoles:
		return in && (tenantRole == Owner || tenantRole == Admin)
	}
	for _, p := range workspacerole.Permissions {
		if string(p.Permission) == perm {
			return in && slices.ContainsFunc(p.Roles, func(r workspacerole.Role) bool { return a.holdsRole(scope, resource, r.Relation(), user, now) })
		}
	}
	return a.holdsRole(scope, resource, perm, user, now)
}

func (a *ACS) decide(scope string, req *acsv1.CheckRequest) acsv1.Decision {
	typ := req.GetResource().GetObjectType()
	res := typ + ":" + req.GetResource().GetObjectId()
	st, sid := req.GetSubject().GetObject().GetObjectType(), req.GetSubject().GetObject().GetObjectId()
	now := a.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if typ == workspacerole.ObjectType && scope != Platform {
		if a.workspace(scope, res, req.GetPermission(), st, sid, now) {
			return acsv1.Decision_DECISION_ALLOWED
		}
		return acsv1.Decision_DECISION_DENIED
	}
	relations := []string{req.GetPermission()}
	if typ == platformrole.ObjectType {
		for _, p := range platformrole.Permissions {
			if string(p.Permission) == req.GetPermission() {
				relations = relations[:0]
				for _, r := range p.Roles {
					relations = append(relations, r.Relation())
				}
			}
		}
	}
	for _, r := range relations {
		if a.holds(scope, res, r, st, sid, "", now) {
			return acsv1.Decision_DECISION_ALLOWED
		}
	}
	return acsv1.Decision_DECISION_DENIED
}

func (a *ACS) Check(ctx context.Context, req *acsv1.CheckRequest) (*acsv1.CheckResponse, error) {
	scope, err := a.enter(ctx, "Check", req.GetTenant(), req.GetResource().GetObjectType())
	if err != nil {
		return nil, err
	}
	if err := a.subjectOK(scope, req.GetSubject()); err != nil {
		return nil, err
	}
	a.note(req.GetConsistency())
	return &acsv1.CheckResponse{Decision: a.decide(scope, req)}, nil
}

func (a *ACS) CheckBulk(ctx context.Context, req *acsv1.CheckBulkRequest) (*acsv1.CheckBulkResponse, error) {
	if len(req.GetItems()) == 0 || len(req.GetItems()) > 100 {
		return nil, refuse(codes.InvalidArgument, "TOO_MANY_ITEMS", "1 to 100 items")
	}
	scope, err := a.enter(ctx, "CheckBulk", req.GetTenant(), req.GetItems()[0].GetResource().GetObjectType())
	if err != nil {
		return nil, err
	}
	a.note(req.GetConsistency())
	out := &acsv1.CheckBulkResponse{}
	for _, it := range req.GetItems() {
		if err := a.subjectOK(scope, it.GetSubject()); err != nil {
			st := status.Convert(err)
			detail := &acsv1.ErrorDetail{Message: st.Message()}
			for _, d := range st.Details() {
				if info, ok := d.(*errdetails.ErrorInfo); ok {
					detail.Reason = info.GetReason()
				}
			}
			out.Items = append(out.Items, &acsv1.CheckBulkResponse_Item{Result: &acsv1.CheckBulkResponse_Item_Error{Error: detail}})
			continue
		}
		out.Items = append(out.Items, &acsv1.CheckBulkResponse_Item{Result: &acsv1.CheckBulkResponse_Item_Response{
			Response: &acsv1.CheckResponse{Decision: a.decide(scope, it)}}})
	}
	return out, nil
}

func (a *ACS) ReadRelationships(ctx context.Context, req *acsv1.ReadRelationshipsRequest) (*acsv1.ReadRelationshipsResponse, error) {
	f := req.GetFilter()
	scope, err := a.enter(ctx, "ReadRelationships", req.GetTenant(), f.GetResourceType())
	if err != nil {
		return nil, err
	}
	a.note(req.GetConsistency())
	now := a.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	out := &acsv1.ReadRelationshipsResponse{}
	var keys []string
	for k, r := range a.rels {
		if r.scope == scope {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		r := a.rels[k]
		typ, id, _ := strings.Cut(r.resource, ":")
		sf := f.GetOptionalSubject()
		switch {
		case typ != f.GetResourceType(),
			f.GetOptionalResourceId() != "" && id != f.GetOptionalResourceId(),
			f.GetOptionalRelation() != "" && r.relation != f.GetOptionalRelation(),
			sf != nil && (sf.GetSubjectType() != r.subjectType || (sf.GetOptionalSubjectId() != "" && sf.GetOptionalSubjectId() != r.subjectID) ||
				(sf.GetOptionalRelation() != "" && sf.GetOptionalRelation() != r.subjectRel)),
			!r.expires.IsZero() && !now.Before(r.expires):
			continue
		}
		pb := &acsv1.Relationship{Resource: &acsv1.ObjectRef{ObjectType: typ, ObjectId: id}, Relation: r.relation,
			Subject: &acsv1.SubjectRef{Object: &acsv1.ObjectRef{ObjectType: r.subjectType, ObjectId: r.subjectID}, OptionalRelation: r.subjectRel}}
		if !r.expires.IsZero() {
			pb.OptionalExpiresAt = timestamppb.New(r.expires)
		}
		out.Relationships = append(out.Relationships, pb)
	}
	return out, nil
}

// expiring reports the module's "user with expiration" relations: the
// activations.
func expiring(resourceType, relation string) bool {
	if resourceType != platformrole.ObjectType {
		return false
	}
	r, eligible, ok := platformrole.RoleOfRelation(relation)
	return ok && !eligible && r != ""
}

// subjectTypes is each relation's allowed subjects in a scope (nil when
// the relation is not in the module there): "user", "team#member",
// "tenant", "product_enablement".
func subjectTypes(scope, resourceType, relation string) []string {
	switch {
	case scope == Platform && resourceType == platformrole.ObjectType:
		if _, _, ok := platformrole.RoleOfRelation(relation); ok {
			return []string{workspacerole.UserType}
		}
	case scope != Platform && resourceType == workspacerole.ObjectType:
		switch relation {
		case workspacerole.TenantRelation:
			return []string{workspacerole.TenantType}
		case workspacerole.EnablementRelation:
			return []string{workspacerole.EnablementType}
		}
		if _, ok := workspacerole.Parse(relation); ok {
			return []string{workspacerole.UserType, workspacerole.TeamType + "#" + workspacerole.TeamMemberRole}
		}
	}
	return nil
}

func (a *ACS) WriteRelationships(ctx context.Context, req *acsv1.WriteRelationshipsRequest) (*acsv1.WriteRelationshipsResponse, error) {
	if len(req.GetUpdates()) == 0 || len(req.GetUpdates()) > 100 {
		return nil, refuse(codes.InvalidArgument, "TOO_MANY_UPDATES", "1 to 100 updates")
	}
	scope, err := a.enter(ctx, "WriteRelationships", req.GetTenant(), req.GetUpdates()[0].GetRelationship().GetResource().GetObjectType())
	if err != nil {
		return nil, err
	}
	var hash [32]byte
	if k := req.GetIdempotencyKey(); k != "" {
		raw, _ := proto.MarshalOptions{Deterministic: true}.Marshal(req)
		hash = sha256.Sum256(raw)
		a.mu.Lock()
		prev, seen := a.keys[k]
		a.mu.Unlock()
		if seen {
			if prev.hash != hash {
				return nil, refuse(codes.InvalidArgument, ReasonIdempotencyReused, "the idempotency key was used for another request")
			}
			return &acsv1.WriteRelationshipsResponse{WrittenAt: &acsv1.ZedToken{Token: prev.token}}, nil
		}
	}
	now := a.Now()
	var touch, del []rel
	for _, u := range req.GetUpdates() {
		r := u.GetRelationship()
		typ := r.GetResource().GetObjectType()
		x := rel{scope: scope, resource: typ + ":" + r.GetResource().GetObjectId(), relation: r.GetRelation(),
			subjectType: r.GetSubject().GetObject().GetObjectType(), subjectID: r.GetSubject().GetObject().GetObjectId(),
			subjectRel: r.GetSubject().GetOptionalRelation()}
		if !strings.HasPrefix(typ, "mailos/") {
			return nil, refuse(codes.PermissionDenied, "GRANT_DENIED", "%s is not the app's own type", typ)
		}
		allowed := subjectTypes(scope, typ, x.relation)
		if allowed == nil {
			return nil, refuse(codes.InvalidArgument, "UNKNOWN_RELATION", "%s#%s is not in the schema (scope %s)", typ, x.relation, scope)
		}
		if scope == Platform {
			if x.subjectType != workspacerole.UserType || x.subjectRel != "" || x.subjectID == "" {
				return nil, refuse(codes.PermissionDenied, ReasonSubjectNotPlatform, "only platform users are subjects in the platform scope")
			}
		} else {
			sub := x.subjectType
			if x.subjectRel != "" {
				sub += "#" + x.subjectRel
			}
			if !slices.Contains(allowed, sub) || x.subjectID == "" || x.subjectID == "*" {
				return nil, refuse(codes.InvalidArgument, "INVALID_SUBJECT", "%s#%s does not take %s", typ, x.relation, sub)
			}
		}
		switch u.GetOperation() {
		case acsv1.RelationshipUpdate_OPERATION_TOUCH:
			if ts := r.GetOptionalExpiresAt(); ts != nil {
				x.expires = ts.AsTime()
			}
			if expiring(typ, x.relation) {
				if x.expires.IsZero() {
					return nil, refuse(codes.InvalidArgument, "EXPIRY_REQUIRED", "%s#%s needs an expiry", typ, x.relation)
				}
				if !x.expires.After(now) || x.expires.After(now.Add(MaxExpiry)) {
					return nil, refuse(codes.InvalidArgument, "EXPIRY_OUT_OF_RANGE", "expires_at must be in the future and within %s", MaxExpiry)
				}
			} else if !x.expires.IsZero() {
				return nil, refuse(codes.InvalidArgument, "EXPIRY_NOT_ALLOWED", "%s#%s does not expire", typ, x.relation)
			}
			if scope != Platform {
				a.mu.Lock()
				in := a.inTenant(scope, x.subjectType, x.subjectID, x.subjectRel)
				a.mu.Unlock()
				if !in {
					return nil, refuse(codes.PermissionDenied, ReasonSubjectNotInTenant, "the subject is not in the app's tenant")
				}
			}
			touch = append(touch, x)
		case acsv1.RelationshipUpdate_OPERATION_DELETE:
			// As ACS (sc-p14): a tenant-scope delete is refused too when the
			// subject is no longer in the tenant.
			if scope != Platform {
				a.mu.Lock()
				in := a.inTenant(scope, x.subjectType, x.subjectID, x.subjectRel)
				a.mu.Unlock()
				if !in {
					return nil, refuse(codes.PermissionDenied, ReasonSubjectNotInTenant, "the subject is not in the app's tenant")
				}
			}
			del = append(del, x)
		default:
			return nil, refuse(codes.InvalidArgument, "BAD_OPERATION", "touch or delete")
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range touch {
		a.rels[x.key()] = x
	}
	for _, x := range del {
		delete(a.rels, x.key())
	}
	a.revision++
	token := strconv.Itoa(a.revision)
	if k := req.GetIdempotencyKey(); k != "" {
		a.keys[k] = idempotent{hash: hash, token: token}
	}
	return &acsv1.WriteRelationshipsResponse{WrittenAt: &acsv1.ZedToken{Token: token}}, nil
}
