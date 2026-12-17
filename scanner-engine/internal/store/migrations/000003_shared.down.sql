-- 共享内核 down：按依赖顺序删除。
-- 该迁移只包含新增表，不涉及存量业务数据；回滚仍应先备份。

DROP TABLE IF EXISTS shared.idempotency_keys;
DROP TABLE IF EXISTS shared.vuln_classes;
DROP TABLE IF EXISTS shared.audit_anchors;
DROP TABLE IF EXISTS shared.audit_events;
DROP SCHEMA IF EXISTS shared;
