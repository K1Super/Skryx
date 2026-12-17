-- P1 实时事件源：用 RULE 在表级变更时发送静态 NOTIFY。
-- 不使用 PL/pgSQL，避免迁移器的多语句拆分与 dollar-quoted 函数体冲突。
-- 载荷只表达“哪张表发生变化”，具体数据由前端按表失效缓存后重新拉取。

CREATE OR REPLACE RULE scan_tasks_insert_notify AS
    ON INSERT TO scanner.scan_tasks DO ALSO NOTIFY skryx_scan_tasks;
CREATE OR REPLACE RULE scan_tasks_update_notify AS
    ON UPDATE TO scanner.scan_tasks DO ALSO NOTIFY skryx_scan_tasks;

CREATE OR REPLACE RULE scan_results_insert_notify AS
    ON INSERT TO scanner.scan_results DO ALSO NOTIFY skryx_scan_results;
CREATE OR REPLACE RULE scan_results_update_notify AS
    ON UPDATE TO scanner.scan_results DO ALSO NOTIFY skryx_scan_results;

CREATE OR REPLACE RULE authorizations_insert_notify AS
    ON INSERT TO scanner.authorizations DO ALSO NOTIFY skryx_authorizations;
CREATE OR REPLACE RULE authorizations_update_notify AS
    ON UPDATE TO scanner.authorizations DO ALSO NOTIFY skryx_authorizations;

CREATE OR REPLACE RULE approvals_insert_notify AS
    ON INSERT TO scanner.approvals DO ALSO NOTIFY skryx_approvals;
CREATE OR REPLACE RULE approvals_update_notify AS
    ON UPDATE TO scanner.approvals DO ALSO NOTIFY skryx_approvals;

CREATE OR REPLACE RULE verifications_insert_notify AS
    ON INSERT TO scanner.verifications DO ALSO NOTIFY skryx_verifications;
CREATE OR REPLACE RULE verifications_update_notify AS
    ON UPDATE TO scanner.verifications DO ALSO NOTIFY skryx_verifications;

CREATE OR REPLACE RULE exploit_runs_insert_notify AS
    ON INSERT TO scanner.exploit_runs DO ALSO NOTIFY skryx_exploit_runs;
CREATE OR REPLACE RULE exploit_runs_update_notify AS
    ON UPDATE TO scanner.exploit_runs DO ALSO NOTIFY skryx_exploit_runs;

CREATE OR REPLACE RULE oast_interactions_insert_notify AS
    ON INSERT TO scanner.oast_interactions DO ALSO NOTIFY skryx_oast_interactions;
