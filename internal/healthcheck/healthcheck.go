// Package healthcheck is the `healthcheck` subcommand of the long-running
// binaries. The image is distroless (no shell, no curl), so its Docker
// HEALTHCHECK runs the binary itself against the process's own listener:
// the server's /ready, the worker's /readyz on the metrics listener.
package healthcheck

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/razatechofficial/mail-os/config"
)

// Timeout bounds one probe, below the image's HEALTHCHECK --timeout.
const Timeout = 4 * time.Second

// Target is the listener a probe calls.
type Target struct {
	// Addr is the address the process binds (host:port); an empty or
	// wildcard host is reached on loopback.
	Addr string
	// TLS is set when the listener serves TLS.
	TLS bool
	// Path is the endpoint, e.g. /ready.
	Path string
}

// URL is the address the probe calls.
func (t Target) URL() (string, error) {
	host, port, err := net.SplitHostPort(t.Addr)
	if err != nil {
		return "", fmt.Errorf("listen address %q: %w", t.Addr, err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	scheme := "http"
	if t.TLS {
		scheme = "https"
	}
	return scheme + "://" + net.JoinHostPort(host, port) + t.Path, nil
}

// Probe GETs the target and returns nil on a 2xx answer.
func Probe(ctx context.Context, t Target) error {
	u, err := t.URL()
	if err != nil {
		return err
	}
	transport := &http.Transport{Proxy: nil}
	if t.TLS {
		// The process's own listener on loopback: its certificate names the
		// service, not 127.0.0.1, and kubelet's HTTPS probes do not verify
		// it either. Only the answer is read.
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} // #nosec G402 -- loopback probe of this process's own listener
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", u, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	return nil
}

// Run is the subcommand. args are the arguments after "healthcheck": an
// optional path in place of the target's own. It returns the exit code,
// 0 when healthy and 1 otherwise, with the reason on stderr.
func Run(args []string, target func() (Target, error), stderr io.Writer) int {
	t, err := target()
	if err == nil {
		switch {
		case len(args) > 1:
			err = errors.New("usage: healthcheck [path]")
		case len(args) == 1 && !strings.HasPrefix(args[0], "/"):
			err = fmt.Errorf("path %q must start with /", args[0])
		case len(args) == 1:
			t.Path = args[0]
		}
	}
	if err == nil {
		err = Probe(context.Background(), t)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "unhealthy: %v\n", err)
		return 1
	}
	return 0
}

// Server is the API server's HTTP listener and its readiness (Postgres and
// Redis).
func Server() (Target, error) {
	l, err := config.LoadListeners()
	if err != nil {
		return Target{}, err
	}
	return Target{Addr: l.HTTP.Addr(), TLS: l.HTTP.TLS.Enabled(), Path: "/ready"}, nil
}

// Worker is the worker's metrics listener, its only HTTP listener, and the
// readiness it serves there (Postgres and Redis).
func Worker() (Target, error) {
	l, err := config.LoadListeners()
	if err != nil {
		return Target{}, err
	}
	if !l.Metrics.Enabled {
		return Target{}, errors.New("the worker serves its health on the metrics listener, and METRICS_ENABLED is off")
	}
	return Target{Addr: l.Metrics.Addr, Path: "/readyz"}, nil
}
