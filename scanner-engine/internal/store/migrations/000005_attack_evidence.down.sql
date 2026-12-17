-- 回滚 P1 进攻侧新增表；scan_results 不涉及结构变更，无需回滚。
DROP TABLE IF EXISTS scanner.exploit_runs;
DROP TABLE IF EXISTS scanner.oast_interactions;
DROP TABLE IF EXISTS scanner.oast_tokens;
DROP TABLE IF EXISTS scanner.verifications;
DROP TABLE IF EXISTS scanner.evidence_refs;
DROP TABLE IF EXISTS scanner.evidence_blobs;
