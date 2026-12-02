-- MailOS role assignment under four eyes (IAM ADR 0001 2b, DEC-20): a
-- workspace may require a second administrator to approve every change to
-- who holds a MailOS role; until then the change waits here. ACS holds the
-- roles themselves; nothing here grants anything.
ALTER TABLE tenant_settings ADD COLUMN IF NOT EXISTS four_eyes_roles BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS workspace_role_requests (
    id           VARCHAR(36) PRIMARY KEY,
    org_id       VARCHAR(36) NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    op           TEXT NOT NULL CHECK (op IN ('grant', 'revoke')),
    subject_type TEXT NOT NULL CHECK (subject_type IN ('user', 'team')),
    subject_id   VARCHAR(36) NOT NULL,
    role         TEXT NOT NULL CHECK (role IN ('admin', 'template_editor', 'template_publisher', 'operator', 'auditor', 'viewer')),
    requested_by VARCHAR(64) NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    decided_by   VARCHAR(64),
    decided_at   TIMESTAMPTZ,
    CONSTRAINT workspace_role_requests_decided_chk CHECK ((status = 'pending') = (decided_at IS NULL))
);

-- One pending request per change.
CREATE UNIQUE INDEX IF NOT EXISTS workspace_role_requests_one_pending
    ON workspace_role_requests (org_id, op, subject_type, subject_id, role) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS workspace_role_requests_org_status ON workspace_role_requests (org_id, status, requested_at);
