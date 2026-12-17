-- 进攻域 down：只回滚本迁移新增的结构。
-- 执行前必须备份；历史 finding 的 status 值不会自动还原为旧语义。

DROP INDEX IF EXISTS scanner.scan_results_cwe_id_idx;
DROP INDEX IF EXISTS scanner.scan_results_asset_id_idx;
DROP INDEX IF EXISTS scanner.scan_results_authz_id_idx;

ALTER TABLE scanner.scan_results DROP COLUMN IF EXISTS last_seen;
ALTER TABLE scanner.scan_results DROP COLUMN IF EXISTS first_seen;
ALTER TABLE scanner.scan_results DROP COLUMN IF EXISTS dedupe_key;
ALTER TABLE scanner.scan_results DROP COLUMN IF EXISTS exploit_state;
ALTER TABLE scanner.scan_results DROP COLUMN IF EXISTS verification_state;
ALTER TABLE scanner.scan_results DROP COLUMN IF EXISTS cwe_id;
ALTER TABLE scanner.scan_results DROP COLUMN IF EXISTS source;
ALTER TABLE scanner.scan_results DROP COLUMN IF EXISTS asset_id;
ALTER TABLE scanner.scan_results DROP COLUMN IF EXISTS authz_id;
ALTER TABLE scanner.scan_tasks DROP COLUMN IF EXISTS authz_id;

DROP TABLE IF EXISTS scanner.approvals;
DROP TABLE IF EXISTS scanner.authorizations;
DROP TABLE IF EXISTS scanner.assets;
