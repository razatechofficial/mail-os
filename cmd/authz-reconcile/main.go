// Command authz-reconcile proves, offline, that ACS holds exactly the
// MailOS roles effective today for one workspace (application/
// workspaceroles; DEC-24: no request-path shadow). It compares the IAM
// snapshot the backfill used with ACS, person by person (missing_in_acs,
// extra_in_acs) and permission by permission through CheckBulk
// (check_missing, check_extra), at least as fresh as the backfill's
// ZedToken, and writes every row as CSV, the excluded holders included.
//
//	authz-reconcile -snapshot snap.json -manifest manifest.json [-out report.csv]
//	authz-reconcile -snapshot snap.json -zedtoken <token> [-out report.csv]
//
// ACS is reached from the server's ACS_* environment (ACS_INSECURE for a
// loopback endpoint only). Exit 0 when there is no difference either way,
// 1 when there is one (or ACS failed), 2 on a usage error. It reads
// nothing from the IAM and prints no secret.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/ilyakaznacheev/cleanenv"

	"github.com/razatechofficial/mail-os/application/workspaceroles"
	"github.com/razatechofficial/mail-os/config"
	"github.com/razatechofficial/mail-os/infrastructure/acs"
)

func main() {
	snapshot := flag.String("snapshot", "", "the IAM snapshot the backfill used (JSON)")
	manifest := flag.String("manifest", "", "the backfill's manifest (its ZedToken)")
	token := flag.String("zedtoken", "", "read at least as fresh as this ZedToken (instead of -manifest)")
	out := flag.String("out", "", "write the CSV here (default: standard output)")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	code, err := run(ctx, *snapshot, *manifest, *token, *out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "authz-reconcile:", err)
	}
	os.Exit(code)
}

func run(ctx context.Context, snapshotFile, manifestFile, token, out string) (int, error) {
	if snapshotFile == "" || (manifestFile == "") == (token == "") {
		return 2, errors.New("usage: -snapshot snap.json (-manifest manifest.json | -zedtoken token) [-out report.csv]")
	}
	var s workspaceroles.Snapshot
	if err := readJSON(snapshotFile, &s); err != nil {
		return 2, err
	}
	if manifestFile != "" {
		var m workspaceroles.Manifest
		if err := readJSON(manifestFile, &m); err != nil {
			return 2, err
		}
		if m.TenantID != s.TenantID || m.Product != s.ConsoleApplicationID {
			return 2, errors.New("the manifest is for another workspace or console application")
		}
		token = m.ZedToken
	}
	p, err := workspaceroles.NewPlan(s)
	if err != nil {
		return 2, err
	}
	ws, closeFn, err := dial(s.ConsoleApplicationID)
	if err != nil {
		return 2, err
	}
	defer closeFn()
	rep, err := workspaceroles.Reconcile{Workspace: ws}.Run(ctx, s, p, token)
	if err != nil {
		return 1, err
	}
	if err := writeTo(out, func(w io.Writer) error { return workspaceroles.WriteCSV(w, rep.Rows) }); err != nil {
		return 2, err
	}
	verdict := "PASS"
	if !rep.Pass() {
		verdict = "FAIL"
	}
	fmt.Fprintf(os.Stderr, "reconcile %s: workspace %s at zedtoken %s; %d people checked; missing_in_acs=%d extra_in_acs=%d check_mismatches=%d\n",
		verdict, rep.TenantID, rep.ZedToken, rep.People, rep.Missing, rep.Extra, rep.CheckMismatches)
	if !rep.Pass() {
		return 1, nil
	}
	return 0, nil
}

// dial connects to ACS from the server's ACS_* environment.
func dial(product string) (*acs.Workspace, func(), error) {
	var cfg config.ACS
	if err := cleanenv.ReadEnv(&cfg); err != nil {
		return nil, nil, fmt.Errorf("ACS configuration: %w", err)
	}
	if !cfg.Enabled() {
		return nil, nil, errors.New("ACS_ENDPOINT is not set")
	}
	if cfg.Insecure {
		host, _, err := net.SplitHostPort(cfg.Endpoint)
		if ip := net.ParseIP(host); err != nil || (host != "localhost" && (ip == nil || !ip.IsLoopback())) {
			return nil, nil, errors.New("ACS_INSECURE is accepted for a loopback ACS_ENDPOINT only")
		}
	}
	c, err := acs.Dial(acs.Config{Endpoint: cfg.Endpoint, ServerName: cfg.ServerName, CAFile: cfg.CAFile, CertFile: cfg.CertFile,
		KeyFile: cfg.KeyFile, TokenURL: cfg.TokenURL, ClientID: cfg.ClientID, Insecure: cfg.Insecure, Timeout: cfg.Timeout})
	if err != nil {
		return nil, nil, err
	}
	return &acs.Workspace{Client: c, Product: product}, func() { _ = c.Close() }, nil
}

func readJSON(name string, v any) error {
	raw, err := os.ReadFile(name) // #nosec G304 -- the operator's own file
	if err != nil {
		return err
	}
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(v); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func writeTo(name string, write func(io.Writer) error) error {
	if name == "" {
		return write(os.Stdout)
	}
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- the operator's own file
	if err != nil {
		return err
	}
	if err := write(f); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
