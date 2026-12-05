package healthcheck

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func server(t *testing.T, tlsOn bool, h http.HandlerFunc) Target {
	t.Helper()
	var s *httptest.Server
	if tlsOn {
		s = httptest.NewTLSServer(h)
	} else {
		s = httptest.NewServer(h)
	}
	t.Cleanup(s.Close)
	return Target{Addr: s.Listener.Addr().String(), TLS: tlsOn, Path: "/ready"}
}

func status(code int, seen *string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if seen != nil {
			*seen = r.URL.Path
		}
		w.WriteHeader(code)
	}
}

func TestProbeHealthyOverPlainHTTPAndTLS(t *testing.T) {
	for _, tlsOn := range []bool{false, true} {
		var path string
		if err := Probe(context.Background(), server(t, tlsOn, status(http.StatusOK, &path))); err != nil {
			t.Fatalf("tls=%v: %v", tlsOn, err)
		}
		if path != "/ready" {
			t.Fatalf("tls=%v: probed %q, want /ready", tlsOn, path)
		}
	}
}

func TestProbeFailures(t *testing.T) {
	if err := Probe(context.Background(), server(t, false, status(http.StatusServiceUnavailable, nil))); err == nil ||
		!strings.Contains(err.Error(), "503") {
		t.Fatalf("503 answer: got %v", err)
	}
	// A redirect is not health: the probe does not follow it.
	if err := Probe(context.Background(), server(t, false, status(http.StatusFound, nil))); err == nil {
		t.Fatal("302 answer: want an error")
	}
	// Plain HTTP to a TLS listener fails rather than hangs.
	tgt := server(t, true, status(http.StatusOK, nil))
	tgt.TLS = false
	if err := Probe(context.Background(), tgt); err == nil {
		t.Fatal("plain HTTP to a TLS listener: want an error")
	}
	if err := Probe(context.Background(), Target{Addr: "127.0.0.1:1", Path: "/ready"}); err == nil {
		t.Fatal("nothing listening: want an error")
	}
}

func TestURLReachesWildcardBindsOnLoopback(t *testing.T) {
	cases := map[Target]string{
		{Addr: ":9102", Path: "/readyz"}:                  "http://127.0.0.1:9102/readyz",
		{Addr: "0.0.0.0:8080", TLS: true, Path: "/ready"}: "https://127.0.0.1:8080/ready",
		{Addr: "[::]:8080", Path: "/ready"}:               "http://127.0.0.1:8080/ready",
		{Addr: "10.1.2.3:8080", Path: "/ready"}:           "http://10.1.2.3:8080/ready",
		{Addr: "[fd00::1]:8080", TLS: true, Path: "/x"}:   "https://[fd00::1]:8080/x",
		{Addr: "localhost:8080", Path: "/health"}:         "http://localhost:8080/health",
	}
	for in, want := range cases {
		got, err := in.URL()
		if err != nil || got != want {
			t.Errorf("%+v: got %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := (Target{Addr: "8080"}).URL(); err == nil {
		t.Error("an address without a port: want an error")
	}
}

func TestRunExitCodesAndPathArgument(t *testing.T) {
	var path string
	tgt := server(t, false, func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		if r.URL.Path == "/down" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	fixed := func() (Target, error) { return tgt, nil }
	var stderr bytes.Buffer
	if code := Run(nil, fixed, &stderr); code != 0 || path != "/ready" {
		t.Fatalf("default path: code %d, path %q, stderr %q", code, path, stderr.String())
	}
	if code := Run([]string{"/health"}, fixed, &stderr); code != 0 || path != "/health" {
		t.Fatalf("path argument: code %d, path %q", code, path)
	}
	for _, args := range [][]string{{"/down"}, {"health"}, {"/a", "/b"}} {
		stderr.Reset()
		if code := Run(args, fixed, &stderr); code != 1 || !strings.HasPrefix(stderr.String(), "unhealthy: ") {
			t.Fatalf("%v: code %d, stderr %q", args, code, stderr.String())
		}
	}
}

func TestTargetsFromConfiguration(t *testing.T) {
	dir := t.TempDir()
	yaml := "http:\n  host: 0.0.0.0\n  port: 8443\npostgres:\n  host: db\nmetrics:\n  addr: \":9300\"\n"
	if err := os.WriteFile(filepath.Join(dir, "production.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir()) // no stray .env
	t.Setenv("CONFIG_DIR", dir)
	t.Setenv("APP_ENV", "production")
	t.Setenv("HTTP_TLS_CERT_FILE", "/tls/tls.crt")
	t.Setenv("HTTP_TLS_KEY_FILE", "/tls/tls.key")

	srv, err := Server()
	if err != nil {
		t.Fatal(err)
	}
	if want := (Target{Addr: "0.0.0.0:8443", TLS: true, Path: "/ready"}); srv != want {
		t.Fatalf("server: got %+v, want %+v", srv, want)
	}
	wrk, err := Worker()
	if err != nil {
		t.Fatal(err)
	}
	if want := (Target{Addr: ":9300", Path: "/readyz"}); wrk != want {
		t.Fatalf("worker: got %+v, want %+v", wrk, want)
	}

	t.Setenv("METRICS_ENABLED", "false")
	if _, err := Worker(); err == nil || !strings.Contains(err.Error(), "METRICS_ENABLED") {
		t.Fatalf("metrics off: got %v", err)
	}
}
