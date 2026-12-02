package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	app "github.com/razatechofficial/mail-os/application/workspaceroles"
	"github.com/razatechofficial/mail-os/domain/workspacerole"
)

// WorkspaceRoleRequestRepository stores role changes waiting for a second
// administrator (workspace_role_requests).
type WorkspaceRoleRequestRepository struct {
	db *Pool
}

var _ app.Requests = (*WorkspaceRoleRequestRepository)(nil)

// NewWorkspaceRoleRequestRepository returns the repository.
func NewWorkspaceRoleRequestRepository(db *Pool) *WorkspaceRoleRequestRepository {
	return &WorkspaceRoleRequestRepository{db: db}
}

const roleRequestColumns = `id, org_id, op, subject_type, subject_id, role, requested_by, requested_at, expires_at, status,
	COALESCE(decided_by, ''), decided_at`

func scanRoleRequest(row pgx.Row) (app.Request, error) {
	var r app.Request
	var op, role string
	err := row.Scan(&r.ID, &r.TenantID, &op, &r.Subject.Type, &r.Subject.ID, &role, &r.RequestedBy, &r.RequestedAt,
		&r.ExpiresAt, &r.Status, &r.DecidedBy, &r.DecidedAt)
	r.Op, r.Role = app.Op(op), workspacerole.Role(role)
	return r, err
}

// Create stores a pending request.
func (r *WorkspaceRoleRequestRepository) Create(ctx context.Context, q app.Request) error {
	_, err := QuerierFromContext(ctx, r.db).Exec(ctx, `
		INSERT INTO workspace_role_requests (id, org_id, op, subject_type, subject_id, role, requested_by, requested_at, expires_at, status)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending')`,
		q.ID, q.TenantID, string(q.Op), q.Subject.Type, q.Subject.ID, string(q.Role), q.RequestedBy, q.RequestedAt, q.ExpiresAt)
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return app.ErrDuplicate
	}
	return err
}

// Get reads one request of the tenant.
func (r *WorkspaceRoleRequestRepository) Get(ctx context.Context, tenant, id string) (app.Request, error) {
	q, err := scanRoleRequest(QuerierFromContext(ctx, r.db).QueryRow(ctx,
		`SELECT `+roleRequestColumns+` FROM workspace_role_requests WHERE org_id = $1 AND id = $2`, tenant, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return app.Request{}, app.ErrNoRequest
	}
	return q, err
}

// Pending lists the tenant's requests still waiting at now, oldest first.
func (r *WorkspaceRoleRequestRepository) Pending(ctx context.Context, tenant string, now time.Time) ([]app.Request, error) {
	rows, err := QuerierFromContext(ctx, r.db).Query(ctx, `SELECT `+roleRequestColumns+` FROM workspace_role_requests
		WHERE org_id = $1 AND status = 'pending' AND expires_at > $2 ORDER BY requested_at LIMIT 200`, tenant, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []app.Request{}
	for rows.Next() {
		q, err := scanRoleRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// Decide closes a pending request.
func (r *WorkspaceRoleRequestRepository) Decide(ctx context.Context, tenant, id, status, by string, at time.Time) error {
	tag, err := QuerierFromContext(ctx, r.db).Exec(ctx, `
		UPDATE workspace_role_requests SET status = $3, decided_by = $4, decided_at = $5
		WHERE org_id = $1 AND id = $2 AND status = 'pending' AND expires_at > $5`, tenant, id, status, by, at)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return app.ErrNotPending
	}
	return nil
}
