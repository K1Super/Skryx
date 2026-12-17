DROP RULE IF EXISTS replay_runs_insert_notify ON scanner.replay_runs;
DROP RULE IF EXISTS replay_runs_update_notify ON scanner.replay_runs;
DROP TABLE IF EXISTS scanner.replay_runs;

-- 回滚前移除 replay 证据引用，否则旧约束无法重建。
DELETE FROM scanner.evidence_refs WHERE owner_type = 'replay';
ALTER TABLE scanner.evidence_refs DROP CONSTRAINT IF EXISTS evidence_refs_owner_type_check;
ALTER TABLE scanner.evidence_refs ADD CONSTRAINT evidence_refs_owner_type_check
    CHECK (owner_type IN ('finding', 'verification', 'exploit_run', 'report', 'flow', 'audit'));
