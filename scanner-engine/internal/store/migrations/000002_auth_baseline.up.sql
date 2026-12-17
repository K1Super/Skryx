-- 认证基线：把原先由 auth 模块运行时 DDL 创建的表纳入版本化迁移。
-- 全部使用 IF NOT EXISTS，兼容已存在认证表的存量数据库。

CREATE SCHEMA IF NOT EXISTS scanner;

CREATE TABLE IF NOT EXISTS scanner.admin_users (
    id uuid PRIMARY KEY,
    username text NOT NULL UNIQUE,
    password_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scanner.admin_sessions (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES scanner.admin_users(id) ON DELETE CASCADE,
    token_hash text NOT NULL UNIQUE,
    remote_addr text NOT NULL DEFAULT '',
    user_agent text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);

ALTER TABLE scanner.admin_sessions ADD COLUMN IF NOT EXISTS last_seen_at timestamptz NOT NULL DEFAULT now();

CREATE INDEX IF NOT EXISTS admin_sessions_expires_at_idx ON scanner.admin_sessions (expires_at);
CREATE INDEX IF NOT EXISTS admin_sessions_last_seen_at_idx ON scanner.admin_sessions (last_seen_at);

CREATE TABLE IF NOT EXISTS scanner.auth_audit_logs (
    id uuid PRIMARY KEY,
    actor text NOT NULL DEFAULT '',
    event text NOT NULL,
    method text NOT NULL DEFAULT '',
    path text NOT NULL DEFAULT '',
    status integer NOT NULL DEFAULT 0,
    remote_addr text NOT NULL DEFAULT '',
    user_agent text NOT NULL DEFAULT '',
    detail text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS auth_audit_logs_created_at_idx ON scanner.auth_audit_logs (created_at DESC);
