-- P3 攻防闭环：finding → 规则提案 → 编译诊断 → 观测部署 → 回放 → 晋级/回滚。
-- 提案持有可序列化的 SecLang 文本与结构化诊断，不存编译对象。

CREATE SEQUENCE IF NOT EXISTS shield.loop_rule_id_seq
    START WITH 990100 INCREMENT BY 1 MAXVALUE 990989 MINVALUE 990100 NO CYCLE;

CREATE TABLE IF NOT EXISTS shield.loop_proposals (
    id uuid PRIMARY KEY,
    finding_id uuid NOT NULL,
    site_id uuid NOT NULL REFERENCES shield.sites(id) ON DELETE CASCADE,
    policy_id uuid NOT NULL REFERENCES shield.policies(id) ON DELETE RESTRICT,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    cwe text NOT NULL DEFAULT '',
    category text NOT NULL DEFAULT '',
    strategy text NOT NULL CHECK (strategy IN ('crs_threshold', 'virtual_patch')),
    status text NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft', 'compiled', 'observe', 'active', 'retired', 'rejected')),
    rule_id integer NOT NULL CHECK (rule_id BETWEEN 990100 AND 990989),
    rule_text text NOT NULL DEFAULT '' CHECK (length(rule_text) <= 16384),
    diagnosis jsonb NOT NULL DEFAULT '{}'::jsonb,
    rule_diff text NOT NULL DEFAULT '',
    sample jsonb NOT NULL DEFAULT '{}'::jsonb,
    version bigint NOT NULL DEFAULT 1,
    compiled_at timestamptz,
    deployed_at timestamptz,
    activated_at timestamptz,
    retired_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS loop_proposals_rule_id_key ON shield.loop_proposals (rule_id);
CREATE INDEX IF NOT EXISTS loop_proposals_site_idx ON shield.loop_proposals (site_id, created_at DESC);
CREATE INDEX IF NOT EXISTS loop_proposals_status_idx ON shield.loop_proposals (status, created_at DESC);
CREATE INDEX IF NOT EXISTS loop_proposals_finding_idx ON shield.loop_proposals (finding_id);

-- 部署的虚拟补丁会改变站点 WAF 行为，控制台需要实时刷新提案状态。
CREATE OR REPLACE RULE loop_proposals_insert_notify AS
    ON INSERT TO shield.loop_proposals DO ALSO NOTIFY skryx_loop_proposals;
CREATE OR REPLACE RULE loop_proposals_update_notify AS
    ON UPDATE TO shield.loop_proposals DO ALSO NOTIFY skryx_loop_proposals;
CREATE OR REPLACE RULE loop_proposals_delete_notify AS
    ON DELETE TO shield.loop_proposals DO ALSO NOTIFY skryx_loop_proposals;
