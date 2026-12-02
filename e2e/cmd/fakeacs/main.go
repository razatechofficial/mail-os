//go:build e2e

// Command fakeacs is the ACS the e2e suite runs MailOS against: it serves
// internal/testutil/fakeacs (the acs.v1 calls MailOS makes, the platform
// scope, user subjects only, the 8 h expiry horizon, expired relationships
// granting nothing) over plaintext gRPC on loopback. Each call must carry a
// bearer token the IAM issued for api://acs (verified against the issuer's
// JWKS), as ACS's app gateway requires; the client certificate binding is
// not modelled. Relationships live in memory for the life of the process.
//
// The tenant plane's core facts (MailOS's tenant bindings, memberships,
// teams, product enablements), which the IAM writes in ACS, are set with
// -control-addr: a loopback HTTP endpoint taking one JSON operation per
// POST /core, e.g.
//
//	{"op":"bind","tenant":"<tid>"}
//	{"op":"member","tenant":"<tid>","user":"<uuid>","role":"owner|admin|member"}
//	{"op":"team","tenant":"<tid>","team":"<uuid>"}
//	{"op":"team_member","team":"<uuid>","user":"<uuid>"}
//	{"op":"enable","tenant":"<tid>","product":"<console application>"}
//	{"op":"roles","tenant":"<tid>","user":"<uuid>","roles":["mailos_admin",...]}
//	{"op":"down","tenant":"<tid>"} and {"op":"up","tenant":"<tid>"}
//
// ("roles" sets the person's MailOS roles exactly, a test fixture: in
// production MailOS's role-assignment API writes them; "down" makes every
// call in that tenant's scope answer UNAVAILABLE until "up")
// and unbind, unmember, team_unmember, disable likewise.
//
//	fakeacs -addr 127.0.0.1:18184 -iam-issuer http://127.0.0.1:18190 [-control-addr 127.0.0.1:18185]
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"google.golang.org/grpc"

	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/jwt"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeacs"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18184", "gRPC listen address (loopback)")
	issuer := flag.String("iam-issuer", "", "the IAM whose api://acs tokens are accepted")
	control := flag.String("control-addr", "", "loopback HTTP address for the core facts (POST /core); none when empty")
	flag.Parse()
	for _, a := range []string{*addr, *control} {
		if a != "" && !loopback(a) {
			log.Fatalf("fakeacs: refusing to listen on %s: it is plaintext", a)
		}
	}
	if *issuer == "" {
		log.Fatal("fakeacs: -iam-issuer is required")
	}
	v := jwt.NewVerifier(jwt.Config{Issuer: *issuer, MinRefresh: time.Second})
	a := fakeacs.New()
	a.Authenticate = func(ctx context.Context, token string) error {
		if token == "" {
			return errors.New("no bearer token")
		}
		claims, err := v.Verify(ctx, token, "at+jwt")
		if err != nil {
			return err
		}
		if err := v.CheckTimes(claims); err != nil {
			return err
		}
		if !slices.Contains(jwt.Audiences(claims), "api://acs") {
			return fmt.Errorf("audience %v is not api://acs", jwt.Audiences(claims))
		}
		return nil
	}
	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("fakeacs: %v", err)
	}
	s := grpc.NewServer()
	a.Register(s)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *control != "" {
		srv := &http.Server{Addr: *control, Handler: controlHandler(a), ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("fakeacs: control: %v", err)
			}
		}()
		defer srv.Close()
		log.Printf("fakeacs: core facts on http://%s/core", *control)
	}
	go func() {
		<-ctx.Done()
		s.GracefulStop()
	}()
	log.Printf("fakeacs: listening on %s, tokens from %s", *addr, *issuer)
	if err := s.Serve(lis); err != nil {
		log.Fatalf("fakeacs: %v", err)
	}
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// coreOp is one core fact the IAM would write in ACS.
type coreOp struct {
	Op      string   `json:"op"`
	Tenant  string   `json:"tenant"`
	User    string   `json:"user"`
	Role    string   `json:"role"`
	Team    string   `json:"team"`
	Product string   `json:"product"`
	Roles   []string `json:"roles"`
}

func controlHandler(a *fakeacs.ACS) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /core", func(w http.ResponseWriter, r *http.Request) {
		var op coreOp
		dec := json.NewDecoder(io.LimitReader(r.Body, 4<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&op); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		need := func(vals ...string) bool {
			for _, v := range vals {
				if v == "" {
					http.Error(w, "missing field for "+op.Op, http.StatusBadRequest)
					return false
				}
			}
			return true
		}
		switch op.Op {
		case "bind":
			if need(op.Tenant) {
				a.Bind(op.Tenant)
			}
		case "unbind":
			if need(op.Tenant) {
				a.Unbind(op.Tenant)
			}
		case "member":
			if !need(op.Tenant, op.User) {
				return
			}
			if !slices.Contains([]string{fakeacs.Owner, fakeacs.Admin, fakeacs.Member}, op.Role) {
				http.Error(w, "role is owner, admin or member", http.StatusBadRequest)
				return
			}
			a.AddMember(op.Tenant, op.User, op.Role)
		case "unmember":
			if need(op.Tenant, op.User) {
				a.RemoveMember(op.Tenant, op.User)
			}
		case "team":
			if need(op.Tenant, op.Team) {
				a.AddTeam(op.Team, op.Tenant)
			}
		case "team_member":
			if need(op.Team, op.User) {
				a.AddTeamMember(op.Team, op.User)
			}
		case "team_unmember":
			if need(op.Team, op.User) {
				a.RemoveTeamMember(op.Team, op.User)
			}
		case "enable":
			if need(op.Tenant, op.Product) {
				a.Enable(op.Tenant, op.Product)
			}
		case "roles":
			if !need(op.Tenant, op.User) {
				return
			}
			var roles []workspacerole.Role
			for _, r := range op.Roles {
				if role, ok := workspacerole.FromIAMRole(r); ok {
					roles = append(roles, role)
				} else if role, ok := workspacerole.Parse(r); ok {
					roles = append(roles, role)
				}
			}
			a.SetRoles(op.Tenant, op.User, roles...)
		case "down", "up":
			if need(op.Tenant) {
				a.SetUnavailableIn(op.Tenant, op.Op == "down")
			}
		case "disable":
			if need(op.Tenant, op.Product) {
				a.Disable(op.Tenant, op.Product)
			}
		default:
			http.Error(w, "unknown op", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}
