-- 回滚 P3 闭环提案：只删除本迁移创建的对象，保留 shield schema 其余数据。
DROP TABLE IF EXISTS shield.loop_proposals;
DROP SEQUENCE IF EXISTS shield.loop_rule_id_seq;
