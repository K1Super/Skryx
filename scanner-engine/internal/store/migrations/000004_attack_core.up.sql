-- 进攻域地基：资产、授权、审批，以及 finding 生命周期字段。
-- 历史数据保留，不伪造授权；旧 finding 标记为 legacy。

CREATE TABLE IF NOT EXISTS scanner.assets (
    id uuid PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('domain', 'ip', 'cidr', 'url')),
    value text NOT NULL,
    normalized text NOT NULL,
    environment text NOT NULL DEFAULT 'prod',
    tags text[] NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (kind, normalized)
);

CREATE INDEX IF NOT EXISTS assets_normalized_idx ON scanner.assets (normalized);

CREATE TABLE IF NOT EXISTS scanner.authorizations (
    id uuid PRIMARY KEY,
    asset_id uuid NOT NULL REFERENCES scanner.assets(id) ON DELETE RESTRICT,
    scope jsonb NOT NULL DEFAULT '{}'::jsonb,
    allowed_cidrs text[] NOT NULL DEFAULT '{}',
    not_before timestamptz NOT NULL,
    not_after timestamptz NOT NULL,
    approved_by text NOT NULL DEFAULT '',
    document_ref text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'expired', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (not_after > not_before)
);

CREATE INDEX IF NOT EXISTS authorizations_asset_id_idx ON scanner.authorizations (asset_id);
CREATE INDEX IF NOT EXISTS authorizations_status_idx ON scanner.authorizations (status, not_after);

CREATE TABLE IF NOT EXISTS scanner.approvals (
    id uuid PRIMARY KEY,
    subject_type text NOT NULL,
    subject_id uuid NOT NULL,
    action text NOT NULL,
    scope_hash bytea NOT NULL,
    limits jsonb NOT NULL DEFAULT '{}'::jsonb,
    approved_by text NOT NULL DEFAULT '',
    approved_at timestamptz,
    expires_at timestamptz NOT NULL,
    nonce text NOT NULL UNIQUE,
    used_at timestamptz,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'consumed', 'expired', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS approvals_subject_idx ON scanner.approvals (subject_type, subject_id);
CREATE INDEX IF NOT EXISTS approvals_status_idx ON scanner.approvals (status, expires_at);

ALTER TABLE scanner.scan_tasks ADD COLUMN IF NOT EXISTS authz_id uuid REFERENCES scanner.authorizations(id);
ALTER TABLE scanner.scan_results ADD COLUMN IF NOT EXISTS authz_id uuid REFERENCES scanner.authorizations(id);
ALTER TABLE scanner.scan_results ADD COLUMN IF NOT EXISTS asset_id uuid REFERENCES scanner.assets(id);
ALTER TABLE scanner.scan_results ADD COLUMN IF NOT EXISTS source text NOT NULL DEFAULT 'scan';
ALTER TABLE scanner.scan_results ADD COLUMN IF NOT EXISTS cwe_id text;
ALTER TABLE scanner.scan_results ADD COLUMN IF NOT EXISTS verification_state text NOT NULL DEFAULT 'none';
ALTER TABLE scanner.scan_results ADD COLUMN IF NOT EXISTS exploit_state text NOT NULL DEFAULT 'none';
ALTER TABLE scanner.scan_results ADD COLUMN IF NOT EXISTS dedupe_key text;
ALTER TABLE scanner.scan_results ADD COLUMN IF NOT EXISTS first_seen timestamptz NOT NULL DEFAULT now();
ALTER TABLE scanner.scan_results ADD COLUMN IF NOT EXISTS last_seen timestamptz NOT NULL DEFAULT now();

CREATE INDEX IF NOT EXISTS scan_results_authz_id_idx ON scanner.scan_results (authz_id);
CREATE INDEX IF NOT EXISTS scan_results_asset_id_idx ON scanner.scan_results (asset_id);
CREATE INDEX IF NOT EXISTS scan_results_cwe_id_idx ON scanner.scan_results (cwe_id);

-- 旧 finding 不伪造授权，统一标记为 legacy。
UPDATE scanner.scan_results SET source = 'legacy' WHERE authz_id IS NULL;
UPDATE scanner.scan_results SET cwe_id = cwe WHERE cwe_id IS NULL AND cwe <> '';

-- 状态机归一：unverified -> new，confirmed -> verified。
UPDATE scanner.scan_results SET status = 'new' WHERE status = 'unverified';
UPDATE scanner.scan_results SET status = 'verified' WHERE status = 'confirmed';
ALTER TABLE scanner.scan_results ALTER COLUMN status SET DEFAULT 'new';
