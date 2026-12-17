-- 回滚 P2 防护数据面：shield schema 由本迁移创建，可整体删除。
DROP SCHEMA IF EXISTS shield CASCADE;
