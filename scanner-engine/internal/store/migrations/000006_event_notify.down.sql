-- 回滚实时事件规则。
DROP RULE IF EXISTS oast_interactions_insert_notify ON scanner.oast_interactions;
DROP RULE IF EXISTS exploit_runs_update_notify ON scanner.exploit_runs;
DROP RULE IF EXISTS exploit_runs_insert_notify ON scanner.exploit_runs;
DROP RULE IF EXISTS verifications_update_notify ON scanner.verifications;
DROP RULE IF EXISTS verifications_insert_notify ON scanner.verifications;
DROP RULE IF EXISTS approvals_update_notify ON scanner.approvals;
DROP RULE IF EXISTS approvals_insert_notify ON scanner.approvals;
DROP RULE IF EXISTS authorizations_update_notify ON scanner.authorizations;
DROP RULE IF EXISTS authorizations_insert_notify ON scanner.authorizations;
DROP RULE IF EXISTS scan_results_update_notify ON scanner.scan_results;
DROP RULE IF EXISTS scan_results_insert_notify ON scanner.scan_results;
DROP RULE IF EXISTS scan_tasks_update_notify ON scanner.scan_tasks;
DROP RULE IF EXISTS scan_tasks_insert_notify ON scanner.scan_tasks;
