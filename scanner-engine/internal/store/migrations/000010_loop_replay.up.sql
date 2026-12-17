-- P3 回放验证：攻击/业务样本与回放运行记录。
-- 回放只打 shield 数据面并启用仿真判定，不触达上游业务，避免副作用。

CREATE TABLE IF NOT EXISTS shield.replay_samples (
    id uuid PRIMARY KEY,
    site_id uuid NOT NULL REFERENCES shield.sites(id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('attack', 'business')),
    cwe text NOT NULL DEFAULT '',
    hostname text NOT NULL DEFAULT '',
    method text NOT NULL DEFAULT 'GET'
        CHECK (method IN ('GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE')),
    path text NOT NULL CHECK (length(path) BETWEEN 1 AND 2048 AND path LIKE '/%'),
    headers jsonb NOT NULL DEFAULT '{}'::jsonb,
    body text NOT NULL DEFAULT '' CHECK (length(body) <= 65536),
    source text NOT NULL DEFAULT 'manual' CHECK (source IN ('finding', 'events', 'manual')),
    requires_confirm boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS replay_samples_site_kind_idx
    ON shield.replay_samples (site_id, kind, created_at DESC);
CREATE INDEX IF NOT EXISTS replay_samples_cwe_idx
    ON shield.replay_samples (site_id, cwe) WHERE kind = 'attack';
-- 自动导入去重：同一站点同类同方法的路径只保留一份。
CREATE UNIQUE INDEX IF NOT EXISTS replay_samples_dedupe_idx
    ON shield.replay_samples (site_id, kind, method, path);

CREATE TABLE IF NOT EXISTS shield.replay_runs (
    id uuid PRIMARY KEY,
    proposal_id uuid NOT NULL REFERENCES shield.loop_proposals(id) ON DELETE CASCADE,
    site_id uuid NOT NULL,
    proposal_version bigint NOT NULL DEFAULT 0,
    status text NOT NULL DEFAULT 'running'
        CHECK (status IN ('running', 'passed', 'failed', 'inconclusive')),
    attack_total integer NOT NULL DEFAULT 0 CHECK (attack_total >= 0),
    attack_blocked integer NOT NULL DEFAULT 0 CHECK (attack_blocked >= 0),
    business_total integer NOT NULL DEFAULT 0 CHECK (business_total >= 0),
    business_blocked integer NOT NULL DEFAULT 0 CHECK (business_blocked >= 0),
    block_rate real NOT NULL DEFAULT 0,
    false_positive_rate real NOT NULL DEFAULT 0,
    min_attack integer NOT NULL DEFAULT 100,
    min_business integer NOT NULL DEFAULT 500,
    threshold_block real NOT NULL DEFAULT 0.95,
    threshold_fp real NOT NULL DEFAULT 0.001,
    detail jsonb NOT NULL DEFAULT '{}'::jsonb,
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS replay_runs_proposal_idx
    ON shield.replay_runs (proposal_id, created_at DESC);
CREATE INDEX IF NOT EXISTS replay_runs_status_idx
    ON shield.replay_runs (status, created_at DESC);

CREATE OR REPLACE RULE replay_runs_insert_notify AS
    ON INSERT TO shield.replay_runs DO ALSO NOTIFY skryx_loop_replays;
CREATE OR REPLACE RULE replay_runs_update_notify AS
    ON UPDATE TO shield.replay_runs DO ALSO NOTIFY skryx_loop_replays;
