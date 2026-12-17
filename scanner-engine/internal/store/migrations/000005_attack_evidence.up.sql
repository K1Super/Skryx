-- P1 进攻侧真实化：证据链、验证记录、OAST 回调与受控利用运行。
-- 全部前向变更，不重命名既有表；历史 finding 不关联新表，保持只读。

CREATE TABLE IF NOT EXISTS scanner.evidence_blobs (
    sha256 bytea PRIMARY KEY CHECK (octet_length(sha256) = 32),
    media_type text NOT NULL,
    size_bytes bigint NOT NULL CHECK (size_bytes >= 0),
    storage_path text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scanner.evidence_refs (
    id uuid PRIMARY KEY,
    blob_sha bytea NOT NULL REFERENCES scanner.evidence_blobs(sha256) ON DELETE RESTRICT,
    owner_type text NOT NULL CHECK (owner_type IN ('finding', 'verification', 'exploit_run', 'report', 'flow', 'audit')),
    owner_id uuid NOT NULL,
    retention_until timestamptz,
    pinned boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS evidence_refs_owner_idx ON scanner.evidence_refs (owner_type, owner_id);
CREATE INDEX IF NOT EXISTS evidence_refs_blob_idx ON scanner.evidence_refs (blob_sha);
CREATE INDEX IF NOT EXISTS evidence_refs_retention_idx ON scanner.evidence_refs (retention_until) WHERE pinned = false;

CREATE TABLE IF NOT EXISTS scanner.verifications (
    id uuid PRIMARY KEY,
    finding_id uuid NOT NULL REFERENCES scanner.scan_results(id) ON DELETE CASCADE,
    authz_id uuid REFERENCES scanner.authorizations(id),
    class text NOT NULL DEFAULT '',
    verifier text NOT NULL,
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'running', 'verified', 'failed', 'inconclusive')),
    result jsonb NOT NULL DEFAULT '{}'::jsonb,
    error text NOT NULL DEFAULT '',
    evidence_ref uuid REFERENCES scanner.evidence_refs(id) ON DELETE SET NULL,
    started_at timestamptz,
    finished_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS verifications_finding_idx ON scanner.verifications (finding_id, created_at DESC);
CREATE INDEX IF NOT EXISTS verifications_status_idx ON scanner.verifications (status, created_at DESC);
-- 同一 finding 同时只允许一个进行中的验证，防止双击与并发重复执行。
CREATE UNIQUE INDEX IF NOT EXISTS verifications_active_idx
    ON scanner.verifications (finding_id) WHERE status IN ('pending', 'running');

CREATE TABLE IF NOT EXISTS scanner.oast_tokens (
    token text PRIMARY KEY,
    finding_id uuid REFERENCES scanner.scan_results(id) ON DELETE CASCADE,
    authz_id uuid REFERENCES scanner.authorizations(id),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'expired', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS oast_tokens_finding_idx ON scanner.oast_tokens (finding_id, created_at DESC);
CREATE INDEX IF NOT EXISTS oast_tokens_expiry_idx ON scanner.oast_tokens (status, expires_at);

CREATE TABLE IF NOT EXISTS scanner.oast_interactions (
    id uuid PRIMARY KEY,
    token text NOT NULL REFERENCES scanner.oast_tokens(token) ON DELETE CASCADE,
    finding_id uuid REFERENCES scanner.scan_results(id) ON DELETE SET NULL,
    protocol text NOT NULL CHECK (protocol IN ('dns', 'http')),
    remote_addr inet,
    query_name text NOT NULL DEFAULT '',
    method text NOT NULL DEFAULT '',
    path text NOT NULL DEFAULT '',
    user_agent text NOT NULL DEFAULT '',
    detail jsonb NOT NULL DEFAULT '{}'::jsonb,
    fingerprint bytea NOT NULL CHECK (octet_length(fingerprint) = 32),
    occurred_at timestamptz NOT NULL DEFAULT now(),
    received_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (token, fingerprint)
);

CREATE INDEX IF NOT EXISTS oast_interactions_token_idx ON scanner.oast_interactions (token, received_at DESC);
CREATE INDEX IF NOT EXISTS oast_interactions_finding_idx ON scanner.oast_interactions (finding_id, received_at DESC);
CREATE INDEX IF NOT EXISTS oast_interactions_received_idx ON scanner.oast_interactions (received_at DESC, id);

CREATE TABLE IF NOT EXISTS scanner.exploit_runs (
    id uuid PRIMARY KEY,
    finding_id uuid NOT NULL REFERENCES scanner.scan_results(id) ON DELETE CASCADE,
    authz_id uuid REFERENCES scanner.authorizations(id),
    approval_id uuid REFERENCES scanner.approvals(id) ON DELETE RESTRICT,
    capability text NOT NULL CHECK (capability IN ('S2', 'S3')),
    module text NOT NULL,
    status text NOT NULL DEFAULT 'pending_approval'
        CHECK (status IN ('pending_approval', 'approved', 'running', 'succeeded', 'failed', 'aborted')),
    params jsonb NOT NULL DEFAULT '{}'::jsonb,
    limits jsonb NOT NULL DEFAULT '{}'::jsonb,
    output_ref uuid REFERENCES scanner.evidence_refs(id) ON DELETE SET NULL,
    error text NOT NULL DEFAULT '',
    started_at timestamptz,
    finished_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS exploit_runs_finding_idx ON scanner.exploit_runs (finding_id, created_at DESC);
CREATE INDEX IF NOT EXISTS exploit_runs_status_idx ON scanner.exploit_runs (status, created_at DESC);
CREATE INDEX IF NOT EXISTS exploit_runs_approval_idx ON scanner.exploit_runs (approval_id);
