-- 认证基线迁移的 down 仅作为占位。
-- admin_users / admin_sessions / auth_audit_logs 在迁移接管前已存在于存量数据库，
-- 直接 DROP 会销毁管理员与会话数据，因此基线迁移不提供破坏性回滚。
SELECT 1;
