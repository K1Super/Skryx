-- P2 防护数据面：站点、策略、域名归属、规则版本与事件。
-- 事件按 occurred_at 范围分区，先建默认分区，后续由分区管理器按小时挂载。

CREATE SCHEMA IF NOT EXISTS shield;

CREATE TABLE IF NOT EXISTS shield.policies (
    id uuid PRIMARY KEY,
    name text NOT NULL UNIQUE,
    paranoia_level integer NOT NULL DEFAULT 1 CHECK (paranoia_level BETWEEN 1 AND 4),
    inbound_threshold integer NOT NULL DEFAULT 5 CHECK (inbound_threshold >= 0),
    outbound_threshold integer NOT NULL DEFAULT 4 CHECK (outbound_threshold >= 0),
    request_body_limit bigint NOT NULL DEFAULT 1048576 CHECK (request_body_limit BETWEEN 1024 AND 67108864),
    response_body_limit bigint NOT NULL DEFAULT 1048576 CHECK (response_body_limit BETWEEN 1024 AND 67108864),
    rate_limit_per_second integer NOT NULL DEFAULT 0 CHECK (rate_limit_per_second BETWEEN 0 AND 100000),
    response_check boolean NOT NULL DEFAULT false,
    rule_exclusions jsonb NOT NULL DEFAULT '[]'::jsonb,
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS shield.sites (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    upstream_url text NOT NULL,
    tls_mode text NOT NULL DEFAULT 'off' CHECK (tls_mode IN ('off', 'static', 'acme')),
    policy_id uuid NOT NULL REFERENCES shield.policies(id) ON DELETE RESTRICT,
    mode text NOT NULL DEFAULT 'observe' CHECK (mode IN ('observe', 'block')),
    fail_mode text NOT NULL DEFAULT 'open' CHECK (fail_mode IN ('open', 'closed')),
    enabled boolean NOT NULL DEFAULT true,
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS shield_sites_policy_idx ON shield.sites (policy_id);
CREATE INDEX IF NOT EXISTS shield_sites_enabled_idx ON shield.sites (enabled) WHERE enabled;

CREATE TABLE IF NOT EXISTS shield.site_hostnames (
    hostname text PRIMARY KEY CHECK (hostname = lower(hostname)),
    site_id uuid NOT NULL REFERENCES shield.sites(id) ON DELETE CASCADE,
    verification_token text NOT NULL DEFAULT '',
    verified_at timestamptz,
    last_checked_at timestamptz,
    last_error text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS shield_site_hostnames_site_idx ON shield.site_hostnames (site_id);

CREATE TABLE IF NOT EXISTS shield.rule_versions (
    id uuid PRIMARY KEY,
    source text NOT NULL CHECK (source IN ('crs', 'custom', 'virtual_patch')),
    version text NOT NULL,
    sha256 bytea CHECK (sha256 IS NULL OR octet_length(sha256) = 32),
    rule_count integer NOT NULL DEFAULT 0 CHECK (rule_count >= 0),
    active boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS shield_rule_versions_active_idx
    ON shield.rule_versions (source) WHERE active;

CREATE TABLE IF NOT EXISTS shield.events (
    id uuid NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    site_id uuid NOT NULL,
    request_id text NOT NULL DEFAULT '',
    client_ip inet,
    method text NOT NULL DEFAULT '',
    path text NOT NULL DEFAULT '',
    action text NOT NULL CHECK (action IN ('pass', 'detected', 'blocked', 'rate_limited', 'error')),
    inbound_score integer NOT NULL DEFAULT 0,
    outbound_score integer NOT NULL DEFAULT 0,
    rules jsonb NOT NULL DEFAULT '[]'::jsonb,
    cwe text[] NOT NULL DEFAULT '{}',
    duration_ms integer NOT NULL DEFAULT 0,
    request_bytes bigint NOT NULL DEFAULT 0,
    response_bytes bigint NOT NULL DEFAULT 0,
    fingerprint bytea,
    sampled boolean NOT NULL DEFAULT false,
    sample_rate real NOT NULL DEFAULT 0,
    detail jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (occurred_at, id)
) PARTITION BY RANGE (occurred_at);

CREATE TABLE IF NOT EXISTS shield.events_default PARTITION OF shield.events DEFAULT;

CREATE INDEX IF NOT EXISTS shield_events_site_time_idx ON shield.events (site_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS shield_events_action_time_idx ON shield.events (action, occurred_at DESC);
CREATE INDEX IF NOT EXISTS shield_events_occurred_brin ON shield.events USING brin (occurred_at);

-- 控制台实时刷新站点配置；事件量大，不逐条 NOTIFY。
CREATE OR REPLACE RULE shield_sites_insert_notify AS
    ON INSERT TO shield.sites DO ALSO NOTIFY skryx_shield_sites;
CREATE OR REPLACE RULE shield_sites_update_notify AS
    ON UPDATE TO shield.sites DO ALSO NOTIFY skryx_shield_sites;
CREATE OR REPLACE RULE shield_sites_delete_notify AS
    ON DELETE TO shield.sites DO ALSO NOTIFY skryx_shield_sites;

CREATE OR REPLACE RULE shield_hostnames_insert_notify AS
    ON INSERT TO shield.site_hostnames DO ALSO NOTIFY skryx_shield_hostnames;
CREATE OR REPLACE RULE shield_hostnames_update_notify AS
    ON UPDATE TO shield.site_hostnames DO ALSO NOTIFY skryx_shield_hostnames;
CREATE OR REPLACE RULE shield_hostnames_delete_notify AS
    ON DELETE TO shield.site_hostnames DO ALSO NOTIFY skryx_shield_hostnames;

CREATE OR REPLACE RULE shield_policies_insert_notify AS
    ON INSERT TO shield.policies DO ALSO NOTIFY skryx_shield_policies;
CREATE OR REPLACE RULE shield_policies_update_notify AS
    ON UPDATE TO shield.policies DO ALSO NOTIFY skryx_shield_policies;
