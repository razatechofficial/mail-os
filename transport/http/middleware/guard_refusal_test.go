package middleware

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/razatechofficial/mail-os/domain/workspacerole"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
	"github.com/razatechofficial/mail-os/internal/testutil/fakeacs"
	"github.com/razatechofficial/mail-os/pkg/logger"
)

// observe sends the package logger to an observer for the test.
func observe(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	prev := logger.Log
	logger.Log = zap.New(core)
	t.Cleanup(func() { logger.Log = prev })
	return logs
}

// refusals reads mailos_acs_workspace_refusals_total{reason}.
func refusals(t *testing.T, reason string) float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "mailos_acs_workspace_refusals_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "reason" && l.GetValue() == reason {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

func errorLines(logs *observer.ObservedLogs) int {
	return logs.FilterLevelExact(zapcore.ErrorLevel).Len()
}

// TestUnboundWorkspaceIsQuiet: a workspace whose ACS tenant.bind is not
// approved, whether ACS answers TENANT_MISMATCH (not installed) or
// GRANT_DENIED "no policy" (installed, bind pending), is a plain 404 on
// every request, counted as not_bound and logged at info once per
// workspace per period, never at ERROR.
func TestUnboundWorkspaceIsQuiet(t *testing.T) {
	logs := observe(t)
	ws := fakeacs.NewWorkspaces(t)
	now := time.Now()
	g := Guard{Workspace: ws.Workspace, Audit: &auditLog{}, Now: func() time.Time { return now }}
	notInstalled, pending := uuid.NewString(), uuid.NewString()
	ws.ACS.Install(pending)
	before := refusals(t, acs.RefusalNotBound)

	for _, tid := range []string{notInstalled, pending} {
		p := member(uuid.NewString())
		p.TenantID = tid
		for range 3 {
			w := send(guardRouter(g, p), "GET", "/api/v1/templates")
			if w.Code != http.StatusNotFound || code(w) != "NOT_FOUND" {
				t.Fatalf("%s: %d %s", tid, w.Code, w.Body)
			}
		}
	}
	if got := refusals(t, acs.RefusalNotBound) - before; got != 6 {
		t.Fatalf("not_bound counted %v, want 6", got)
	}
	if n := errorLines(logs); n != 0 {
		t.Fatalf("%d ERROR lines: %v", n, logs.All())
	}
	info := logs.FilterMessageSnippet("workspace not bound to MailOS")
	if info.Len() != 2 {
		t.Fatalf("want one line per workspace, got %d: %v", info.Len(), info.All())
	}
	for _, e := range info.All() {
		f := e.ContextMap()
		if e.Level != zapcore.InfoLevel || f["reason"] != acs.RefusalNotBound || f["suppressed"] != int64(0) {
			t.Fatalf("line %v %v", e.Level, f)
		}
	}
	if acsReasons := []any{info.All()[0].ContextMap()["acs_reason"], info.All()[1].ContextMap()["acs_reason"]}; acsReasons[0] != acs.ReasonTenantMismatch || acsReasons[1] != acs.ReasonGrantDenied {
		t.Fatalf("acs reasons %v", acsReasons)
	}

	// After the period the workspace is logged again, with what was held back.
	now = now.Add(unboundLogEvery)
	p := member(uuid.NewString())
	p.TenantID = pending
	if w := send(guardRouter(g, p), "GET", "/api/v1/templates"); w.Code != http.StatusNotFound {
		t.Fatalf("after the period: %d", w.Code)
	}
	again := logs.FilterMessageSnippet("workspace not bound to MailOS").All()
	if len(again) != 3 || again[2].ContextMap()["suppressed"] != int64(2) || again[2].ContextMap()["tenant"] != pending {
		t.Fatalf("after the period: %v", again)
	}
}

// TestACSFailuresStayErrors: ACS unreachable, or refusing MailOS's own
// request, is 503 and logged at ERROR every time, counted by reason.
func TestACSFailuresStayErrors(t *testing.T) {
	logs := observe(t)
	ws := fakeacs.NewWorkspaces(t)
	sub := uuid.NewString()
	ws.Member(tenant, sub, workspacerole.Viewer)
	p := member(sub)

	down, refused := refusals(t, acs.RefusalUnavailable), refusals(t, acs.RefusalRefused)
	ws.ACS.SetUnavailable(true)
	for range 2 {
		if w := send(guardRouter(Guard{Workspace: ws.Workspace}, p), "GET", "/api/v1/templates"); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("ACS down: %d", w.Code)
		}
	}
	ws.ACS.SetUnavailable(false)
	grant := &fakeacs.Static{Err: &acs.RefusedError{Reason: acs.ReasonGrantDenied, Message: "permission mailos/workspace#x is not in the app's policy"}}
	if w := send(guardRouter(Guard{Workspace: grant}, p), "GET", "/api/v1/templates"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("grant refused: %d", w.Code)
	}
	failed := logs.FilterMessage("acs: tenant plane decision failed")
	if failed.Len() != 3 || failed.FilterLevelExact(zapcore.ErrorLevel).Len() != 3 {
		t.Fatalf("want 3 ERROR lines, got %v", failed.All())
	}
	if d := refusals(t, acs.RefusalUnavailable) - down; d != 2 {
		t.Fatalf("unavailable counted %v", d)
	}
	if d := refusals(t, acs.RefusalRefused) - refused; d != 1 {
		t.Fatalf("refused counted %v", d)
	}
	if logs.FilterMessageSnippet("not bound").Len() != 0 {
		t.Fatal("a failure was logged as not bound")
	}
}

// TestOtherNotFoundRefusalsCounted: not enabled and not a member stay
// 404, counted, without a log line.
func TestOtherNotFoundRefusalsCounted(t *testing.T) {
	logs := observe(t)
	ws := fakeacs.NewWorkspaces(t)
	tid := uuid.NewString()
	ws.ACS.Bind(tid)
	owner, stranger := uuid.NewString(), uuid.NewString()
	ws.ACS.AddMember(tid, owner, fakeacs.Owner)
	notEnabled, notMember := refusals(t, acs.RefusalNotEnabled), refusals(t, acs.RefusalNotInWorkspace)

	p := member(owner)
	p.TenantID = tid
	if w := send(guardRouter(Guard{Workspace: ws.Workspace}, p), "GET", "/api/v1/templates"); w.Code != http.StatusNotFound {
		t.Fatalf("not enabled: %d %s", w.Code, w.Body)
	}
	ws.ACS.Enable(tid, fakeacs.Product)
	p = member(stranger)
	p.TenantID = tid
	if w := send(guardRouter(Guard{Workspace: ws.Workspace}, p), "GET", "/api/v1/templates"); w.Code != http.StatusNotFound {
		t.Fatalf("not a member: %d %s", w.Code, w.Body)
	}
	if refusals(t, acs.RefusalNotEnabled)-notEnabled != 1 || refusals(t, acs.RefusalNotInWorkspace)-notMember != 1 {
		t.Fatal("refusals not counted")
	}
	if logs.Len() != 0 {
		t.Fatalf("logged: %v", logs.All())
	}
}

// TestRateLog: one line per key per period, the rest counted; a full
// table starts afresh rather than growing.
func TestRateLog(t *testing.T) {
	r := &rateLog{every: time.Minute}
	t0 := time.Now()
	if ok, _ := r.allow("a", t0); !ok {
		t.Fatal("first line held back")
	}
	for range 4 {
		if ok, _ := r.allow("a", t0.Add(30*time.Second)); ok {
			t.Fatal("line inside the period let through")
		}
	}
	if ok, _ := r.allow("b", t0); !ok {
		t.Fatal("another key held back")
	}
	if ok, n := r.allow("a", t0.Add(time.Minute)); !ok || n != 4 {
		t.Fatalf("after the period: %v %d", ok, n)
	}
	for i := range rateLogKeys + 1 {
		r.allow(uuid.NewString(), t0)
		if len(r.keys) > rateLogKeys {
			t.Fatalf("%d keys after %d", len(r.keys), i)
		}
	}
}
