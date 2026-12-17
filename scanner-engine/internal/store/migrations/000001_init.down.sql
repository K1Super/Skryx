-- 回滚初始 schema；schema 本身保留，避免影响同库中的其它对象。
DROP TABLE IF EXISTS scanner.scan_reports;
DROP TABLE IF EXISTS scanner.proxy_flows;
DROP TABLE IF EXISTS scanner.scan_results;
DROP TABLE IF EXISTS scanner.scan_tasks;
