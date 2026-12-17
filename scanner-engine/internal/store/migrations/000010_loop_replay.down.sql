-- 回滚 P3 回放验证：只删除本迁移创建的对象。
DROP TABLE IF EXISTS shield.replay_runs;
DROP TABLE IF EXISTS shield.replay_samples;
