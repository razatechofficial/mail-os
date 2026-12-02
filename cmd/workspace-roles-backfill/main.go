// Command workspace-roles-backfill moves one workspace's MailOS roles from
// the IAM's mailos_* custom roles into ACS (mailos/workspace, module v2),
// writing only what is effective today (application/workspaceroles;
// runbook mailOS/docs/runbooks/tenant-plane-acs-migration.md). It reads a
// snapshot exported read-only from the IAM while mailos_* grants are
// frozen, and never calls the IAM.
//
//	workspace-roles-backfill -snapshot snap.json [-plan plan.csv]
//	    dry run: the tuples it would write and the excluded holders, as CSV
//	workspace-roles-backfill -snapshot snap.json -apply -manifest manifest.json [-plan plan.csv]
//	    writes the workspace's structure and the tuples (idempotency keys),
//	    and the manifest: batches, keys and the newest ZedToken
//	workspace-roles-backfill -undo manifest.json
//	    the rollback: deletes the tuples the manifest recorded
//
// ACS is reached as the server does, from ACS_ENDPOINT, ACS_SERVER_NAME,
// ACS_CA_FILE, ACS_CERT_FILE, ACS_KEY_FILE, ACS_TOKEN_URL, ACS_CLIENT_ID,
// ACS_TIMEOUT and ACS_INSECURE (loopback only). Exit 0 on success, 1 when
// ACS refused or failed, 2 on a usage error. It prints no secret.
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
	snapshot := flag.String("snapshot", "", "the IAM snapshot (JSON)")
	planOut := flag.String("plan", "", "write the plan's CSV here (default: standard output on a dry run)")
	apply := flag.Bool("apply", false, "write to ACS (default: dry run)")
	manifest := flag.String("manifest", "", "with -apply: write the manifest here (required)")
	undo := flag.String("undo", "", "delete the tuples this manifest recorded")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	code, err := run(ctx, *snapshot, *planOut, *manifest, *undo, *apply)
	if err != nil {
		fmt.Fprintln(os.Stderr, "workspace-roles-backfill:", err)
	}
	os.Exit(code)
}

func run(ctx context.Context, snapshotFile, planOut, manifestFile, undoFile string, apply bool) (int, error) {
	if undoFile != "" {
		if snapshotFile != "" || apply {
			return 2, errors.New("-undo takes a manifest only")
		}
		var m workspaceroles.Manifest
		if err := readJSON(undoFile, &m); err != nil {
			return 2, err
		}
		ws, closeFn, err := dial(m.Product)
		if err != nil {
			return 2, err
		}
		defer closeFn()
		tok, left, err := workspaceroles.Backfill{Workspace: ws}.Undo(ctx, m)
		for _, t := range left {
			fmt.Printf("undo: kept %s: the subject has left the workspace (ACS refuses the delete; it grants nothing)\n", t)
		}
		if err != nil {
			return 1, err
		}
		fmt.Printf("undo: %d batches removed from workspace %s, %d tuples of departed subjects kept; zedtoken %s\n", len(m.Batches), m.TenantID, len(left), tok)
		return 0, nil
	}
	if snapshotFile == "" || (apply && manifestFile == "") {
		return 2, errors.New("usage: -snapshot snap.json [-plan plan.csv] [-apply -manifest manifest.json] | -undo manifest.json")
	}
	var s workspaceroles.Snapshot
	if err := readJSON(snapshotFile, &s); err != nil {
		return 2, err
	}
	p, err := workspaceroles.NewPlan(s)
	if err != nil {
		return 2, err
	}
	if planOut != "" || !apply {
		if err := writeTo(planOut, func(w io.Writer) error { return workspaceroles.WriteCSV(w, planRows(p)) }); err != nil {
			return 2, err
		}
	}
	fmt.Fprintf(os.Stderr, "plan: workspace %s, %d tuples to write, %d excluded or noted rows\n", p.TenantID, len(p.Writes), len(p.Rows))
	if !apply {
		return 0, nil
	}
	ws, closeFn, err := dial(s.ConsoleApplicationID)
	if err != nil {
		return 2, err
	}
	defer closeFn()
	m, err := workspaceroles.Backfill{Workspace: ws}.Run(ctx, p)
	if werr := writeJSON(manifestFile, m); werr != nil && err == nil {
		err = werr
	}
	if err != nil {
		return 1, err
	}
	fmt.Printf("backfill: workspace %s, %d tuples in %d batches; zedtoken %s\n", m.TenantID, len(p.Writes), len(m.Batches), m.ZedToken)
	return 0, nil
}

// planRows is the plan as CSV rows: a "write" row per tuple, then the
// excluded holders and notes.
func planRows(p workspaceroles.Plan) []workspaceroles.Row {
	var rows []workspaceroles.Row
	for _, h := range p.Writes {
		sub := h.Subject.Type + ":" + h.Subject.ID
		if h.Subject.Relation != "" {
			sub += "#" + h.Subject.Relation
		}
		rows = append(rows, workspaceroles.Row{Kind: "write", Name: string(h.Role), Detail: sub})
	}
	return append(rows, p.Rows...)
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

func writeJSON(name string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(name, append(raw, '\n'), 0o600)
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
