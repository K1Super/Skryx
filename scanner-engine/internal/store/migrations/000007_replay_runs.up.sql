-- P1 请求重放工作台：只允许安全方法，目标必须绑定有效授权，响应正文进入证据链。
-- 证据 owner_type 增加 replay，使重放响应与 finding/verification 共用同一套引用计数与保留策略。

ALTER TABLE scanner.evidence_refs DROP CONSTRAINT IF EXISTS evidence_refs_owner_type_check;
ALTER TABLE scanner.evidence_refs ADD CONSTRAINT evidence_refs_owner_type_check
    CHECK (owner_type IN ('finding', 'verification', 'exploit_run', 'report', 'flow', 'audit', 'replay'));

CREATE TABLE IF NOT EXISTS scanner.replay_runs (
    id uuid PRIMARY KEY,
    authz_id uuid NOT NULL REFERENCES scanner.authorizations(id) ON DELETE RESTRICT,
    method text NOT NULL CHECK (method IN ('GET', 'HEAD', 'OPTIONS')),
    url text NOT NULL,
    request_headers jsonb NOT NULL DEFAULT '{}'::jsonb,
    status_code integer NOT NULL DEFAULT 0 CHECK (status_code >= 0 AND status_code <= 599),
    response_headers jsonb NOT NULL DEFAULT '{}'::jsonb,
    duration_ms integer NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    evidence_ref uuid REFERENCES scanner.evidence_refs(id) ON DELETE SET NULL,
    error text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS replay_runs_authz_idx ON scanner.replay_runs (authz_id, created_at DESC);
CREATE INDEX IF NOT EXISTS replay_runs_created_idx ON scanner.replay_runs (created_at DESC, id DESC);

-- 前端实时刷新重放历史；沿用 RULE + 静态 NOTIFY，载荷只表达表级变更。
CREATE OR REPLACE RULE replay_runs_insert_notify AS
    ON INSERT TO scanner.replay_runs DO ALSO NOTIFY skryx_replay_runs;
CREATE OR REPLACE RULE replay_runs_update_notify AS
    ON UPDATE TO scanner.replay_runs DO ALSO NOTIFY skryx_replay_runs;
