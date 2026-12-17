# Skryx 本地原生部署指南

## 一、前置依赖

### 必需组件

| 组件 | 版本要求 | 用途 | 安装方式 |
|------|----------|------|----------|
| Go | 1.26+ | 扫描引擎构建与运行 | [go.dev/dl](https://go.dev/dl/) |
| Node.js | 18+ | 管理后台构建运行 | [nodejs.org](https://nodejs.org/) |
| PostgreSQL | 15+ | 任务、结果、流量与报告 | [postgresql.org](https://www.postgresql.org/download/) |
| Python | 3.8+ | SQLMap 子进程 | [python.org](https://www.python.org/downloads/) |
| nuclei | 官方版本 | 模板化漏洞检测 | 放入 `scanner-engine/bin/` 或配置 `NUCLEI_PATH` |
| katana | 官方版本 | URL 发现 | 放入 `scanner-engine/bin/` 或配置 `KATANA_PATH` |

### 可选组件

| 组件 | 用途 |
|------|------|
| Microsoft Edge / Google Chrome | PDF 报告渲染，也可通过 `SKX_PDF_RENDERER` 指定路径 |
| curl | 服务健康探测，缺失时降级为端口检查 |

## 二、运行架构

```
scripts/skx.ps1
        │
        ├── PostgreSQL        :5432   平台数据
        ├── scanner-engine    :8082   API
        │                     :8083   被动代理
        │                     :8775   SQLMap API（子进程）
        └── dashboard         :8082   内嵌管理后台（开发模式 :4000）
```

扫描引擎在启动时自动创建 `scanner` schema、任务表、结果表、报告表、代理流量表与 River 队列表，无需手工导入 SQL。

## 三、环境配置

```bash
# Windows
copy .env.example .env.local

# Linux
cp .env.example .env.local
```

配置优先级：默认值 < `scanner-engine/config.yaml` < `.env.local` < 进程环境变量。

关键配置项：

| 变量 | 说明 | 默认值 |
|------|------|--------|
| `PG_HOST` / `PG_PORT` | PostgreSQL 地址 | localhost / 5432 |
| `PG_DB` | 平台数据库名 | skryx |
| `PG_USER` / `PG_PASSWORD` | 数据库账号与口令 | postgres / 必填 |
| `BIND_HOST` | 扫描引擎绑定地址 | 127.0.0.1 |
| `SCANNER_API_PORT` | 扫描引擎 API 端口 | 8082 |
| `SCANNER_PROXY_PORT` | 被动代理端口 | 8083 |
| `DASHBOARD_PORT` | 开发模式 Vite 端口 | 4000 |
| `EGRESS_PORT` | 任务出站代理端口（仅回环） | 8085 |
| `AUTH_SESSION_IDLE_MINUTES` | 管理台会话空闲超时 | 30 |
| `PG_SSLMODE` | PostgreSQL 连接加密模式 | disable |
| `NUCLEI_PATH` / `KATANA_PATH` | 外部引擎二进制路径 | ./bin/*.exe |
| `NUCLEI_TEMPLATES_DIR` | 自定义模板目录 | ./templates/custom |
| `REPORT_RETENTION` | 报告保留数量 | 200 |

数据库口令只写入 `.env.local`，不得写入配置文件或代码。

## 四、数据库初始化

确保 PostgreSQL 已启动，然后执行：

```bat
scripts\skx.ps1 init-db
```

Linux 或其它平台使用 `pwsh -File scripts/skx.ps1 init-db`。脚本会创建 `PG_DB` 指定的数据库。首次启动扫描引擎时自动建表（golang-migrate 版本化迁移）：

- `scanner.scan_tasks` / `scanner.scan_results`
- `scanner.scan_reports` / `scanner.proxy_flows`
- `scanner.admin_users` / `scanner.admin_sessions` / `scanner.auth_audit_logs`
- `public.river_*` 任务队列表

## 五、Windows 部署

```bat
scripts\skx.ps1 start
```

启动流程：校验环境与配置 → 启动 PostgreSQL（Windows 服务）→ 启动扫描引擎与管理后台 → 等待端口就绪 → 自动拉起守护进程。

| 命令 | 说明 |
|------|------|
| `scripts\skx.ps1 check` | 检查 Go、Node、npm、Python、PostgreSQL、模板与端口 |
| `scripts\skx.ps1 init-db` | 创建 PostgreSQL 数据库 |
| `scripts\skx.ps1 start [-Only all\|scanner\|dashboard] [-Dev] [-Rebuild] [-NoWatch]` | 启动服务 |
| `scripts\skx.ps1 stop` / `restart` | 停止 / 重启 |
| `scripts\skx.ps1 status` | 端口、健康与 PID 记录 |
| `scripts\skx.ps1 logs -Name scanner\|dashboard\|watch [-Tail 80] [-Follow]` | 查看日志 |
| `scripts\skx.ps1 build [-Clean] [-InstallDeps]` | 构建 |
| `scripts\skx.ps1 clean -Artifacts\|-Logs\|-All` | 清理 |

生产控制台由 `scanner.exe serve` 内嵌托管，访问 API 端口即可；开发调试使用 `scripts\skx.ps1 start -Dev`。

`start` 会在启动成功后拉起 `scripts\skx.ps1 watch` 守护进程，每 30 秒检查扫描引擎与管理后台，异常退出时自动重启；`stop` 会先停止守护进程，避免停机过程中被重新拉起。

## 六、Linux 部署

统一 CLI 需要 PowerShell 7：

```bash
chmod +x scripts/register-service.sh

pwsh -File scripts/skx.ps1 start
pwsh -File scripts/skx.ps1 check
pwsh -File scripts/skx.ps1 init-db
pwsh -File scripts/skx.ps1 status
pwsh -File scripts/skx.ps1 logs -Name scanner
pwsh -File scripts/skx.ps1 stop
```

注册 systemd 服务：

```bash
sudo ./scripts/register-service.sh
sudo systemctl start skryx-scanner skryx-dashboard
```

## 七、访问端口

| 服务 | 地址 |
|------|------|
| 管理后台与控制面 | http://localhost:8082 |
| 扫描引擎 API | http://127.0.0.1:8082 |
| 被动代理 | http://127.0.0.1:8083 |
| SQLMap API | http://127.0.0.1:8775（由扫描引擎管理） |
| PostgreSQL | localhost:5432 |

## 八、被动代理 HTTPS

1. 生成 MITM CA：

```powershell
cd scanner-engine
.\scanner.exe ca
```

2. 重启扫描引擎。
3. 在管理后台「被动代理」页面下载 CA 证书，安装到浏览器或系统信任根。
4. 将浏览器代理指向 `127.0.0.1:8083`。

未安装 CA 时，HTTPS 仅记录 CONNECT 隧道条目，不解析正文。

## 九、构建与发布

```powershell
# 增量构建
scripts\skx.ps1 build

# 全量清理构建
scripts\skx.ps1 build -Clean
```

构建产物：

- 扫描引擎：`scanner-engine/scanner.exe`
- 管理后台：`dashboard/dist`
- 模板索引缓存：`scanner-engine/.cache/templates-index.json`

模板库更新时替换 `scanner-engine/templates/nuclei-templates-10.5.4` 目录并重启扫描引擎，索引会根据文件指纹自动重建。

### 发布包

```powershell
scripts\release.ps1
# 复用已构建产物
scripts\release.ps1 -SkipBuild -OutDir D:\release
```

输出 `dist/release/skryx-<version>-win-x64.zip`，包含：`scanner.exe`、`config.yaml`、`.env.example`、`README.md`、`docs/deployment.md`、`deploy/systemd`、`scripts/skx.ps1`、`scripts/install-systemd.sh`、`LICENSES/THIRD_PARTY.md`、`NOTICE`、`VERSION` 与 `SHA256SUMS.txt`。发布包不包含数据库口令、管理令牌、TLS 私钥或 MITM CA 私钥。

### 依赖漏洞扫描

```powershell
scripts\vulncheck.ps1
```

- 使用官方 `govulncheck`，未安装时通过 `go run` 临时获取；需要网络访问漏洞库
- `go.mod` 的 `toolchain go1.26.12` 保证使用已修复标准库漏洞的 Go 版本，构建机会自动选择该工具链
- 发布前必须通过；发现漏洞时先升级依赖或工具链，不得带漏洞发版

### WAF 绕过语料回归

```powershell
cd scanner-engine
go test ./internal/shield -run TestWAFBypassCorpus -count=1 -v
```

语料覆盖 SQLi/XSS/路径遍历/命令注入的编码、大小写、注释穿插、空白替代、表单与 JSON 正文，并包含业务样本防误报断言。已知局限：PL1 下部分命令注入样本（管道、分号、`cat`）只被检测但评分未达阻断阈值，需要提高 `paranoia_level` 或收紧站点阈值；该局限在测试中显式归类为 `shouldDetect`。

## 十、版本管理

仓库根目录的 `VERSION` 是唯一版本源，请勿在其他文件重复维护版本号：

- 扫描引擎构建时通过 `-ldflags` 注入版本，未注入时自动回退读取根目录 `VERSION`
- 管理后台构建时由 `vite.config.ts` 读取同一文件并注入 `__APP_VERSION__`
- 启动脚本直接读取 `VERSION` 显示版本

发布时只需修改 `VERSION`，然后重新构建扫描引擎与管理后台。

## 十一、故障排查

### 扫描引擎无法启动

```powershell
# 检查端口占用
netstat -ano | findstr :8082
netstat -ano | findstr :8083

# 检查日志
Get-Content logs\scanner.log -Tail 100
```

常见原因：数据库未启动、`PG_PASSWORD` 为空、`PG_DB` 不存在、8082/8083 被占用。

### 管理后台无法访问

```powershell
netstat -ano | findstr :8082
Get-Content logs\dashboard.log -Tail 100
```

确认 `dashboard/node_modules` 已安装；首次运行需要 `npm install`。

### SQLMap 不可用

扫描引擎启动时会自动拉起 `sqlmapapi.py`。若失败：

```powershell
python --version
Get-Content logs\scanner.log -Tail 100
```

确认 Python 3.8+ 已安装且 `scanner-engine/sqlmap/sqlmapapi.py` 存在。

### 模板中心为空

检查 `scanner-engine/templates/nuclei-templates-10.5.4` 是否存在，删除 `scanner-engine/.cache/templates-index.json` 后重启扫描引擎重建索引。

### PDF 导出失败

确认本机存在 Edge 或 Chrome；也可在 `.env.local` 中设置：

```
SKX_PDF_RENDERER=C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe
```

## 十二、防护数据面（P2）

当前阶段提供站点路由、域名归属验证、反向代理、Coraza + OWASP CRS 观察/阻断、TLS/ACME、请求限额、防护事件与指标。

```powershell
# 1. 先启动 serve，首次启动会生成管理令牌
.\scanner-engine\scanner.exe serve

# 2. 另开终端启动 shield 数据面
.\scanner-engine\scanner.exe shield
```

- 数据面默认 `127.0.0.1:8088`（HTTP）与 `127.0.0.1:8443`（HTTPS），管理口默认 `127.0.0.1:8084`；公网绑定需 `SHIELD_ALLOW_PUBLIC=true`。
- 管理令牌位于 `data/shield/admin.token`（0600），只由 serve 生成，shield 缺失时拒绝启动。
- 在控制台「防护站点」创建站点后，用 HTTP 文件或 DNS TXT 完成域名归属验证；未验证域名不会进入数据面路由。
- TLS 模式：`static` 需要把证书放到 `data/shield/certs/{域名}.crt` 与 `{域名}.key`（私钥 0600）；`acme` 需设置 `SHIELD_ACME_ENABLED=true` 与 `SHIELD_ACME_EMAIL`，只对已验证的 ACME 站点签发。
- SNI 严格路由：未知或未验证域名握手直接失败，没有默认证书；TLS 最低 1.2，HTTP 入口对 TLS 站点 301 跳转，ACME HTTP-01 路径例外。
- 公网启动前置条件：管理员已初始化、TLS 已就绪、至少一个已验证且启用的域名；任一不满足进程直接退出，不降级明文。
- 管理口默认 `/health`、`/status`、`/reload`、`/metrics`；除 `/health` 外均需 `Authorization: Bearer <token>`。
- 常用排障：`data/shield/certs` 权限、证书与域名是否匹配、`/status` 中 `tls_active` 与 `static_certs`、`/metrics` 中 `skryx_shield_tls_handshakes_total{result=...}`。

## 十三、服务托管（Windows 服务 / systemd）

### Windows 服务

```powershell
# 以管理员身份运行
.\scripts\skx.ps1 build
.\scripts\skx.ps1 service -ServiceAction install -Mode all
.\scripts\skx.ps1 service -ServiceAction status
sc.exe query SkryxServe
```

- 注册两个服务：`SkryxServe`（控制面）与 `SkryxShield`（防护数据面），启动类型为自动，失败时按 5s/15s/60s 重启
- ImagePath 为 `scanner.exe service run serve|shield`；进程工作目录固定为可执行文件目录，配置从同目录 `config.yaml` 与上级 `.env.local` 读取
- 日志写入 `scanner-engine\logs\service-serve.log` 与 `service-shield.log`
- 卸载：`.\scripts\skx.ps1 service -ServiceAction uninstall -Mode all`
- 服务账户默认为 LocalSystem；如需降权，必须保证该账户能绑定 80/443、读取证书目录与日志目录

### Linux systemd

```bash
sudo /opt/skryx/scanner service install serve
sudo /opt/skryx/scanner service install shield
systemctl status skryx-serve skryx-shield
journalctl -u skryx-serve -f
```

- 生成 `/etc/systemd/system/skryx-serve.service` 与 `skryx-shield.service`，`EnvironmentFile` 指向安装目录 `.env.local`
- 模板见 `deploy/systemd/`，也可用 `sudo scripts/install-systemd.sh /opt/skryx` 一次安装
- 卸载：`sudo /opt/skryx/scanner service uninstall serve`（shield 同理）

## 十四、备份、恢复与升级

### 备份

```powershell
.\scripts\skx.ps1 backup
# 或指定目录
.\scripts\skx.ps1 backup -BackupDir D:\skryx-backup
```

每次生成 `backups/<时间戳>/`：

- `database.dump`：`pg_dump -Fc` 全库备份
- `evidence.zip`：证据目录打包（不存在或为空时跳过并告警）
- `config.yaml`、`VERSION`：配置与版本快照
- `snapshot.json`：脱敏配置摘要，不含口令、令牌与私钥
- `SHA256SUMS`：上述文件的 SHA-256 清单

备份包含数据库与证据正文，必须存放在加密卷；`.env.local`、MITM CA 私钥、shield TLS 私钥与管理令牌需单独安全备份。

### 恢复

```powershell
.\scripts\skx.ps1 stop
.\scripts\skx.ps1 restore -BackupPath backups\20261215_041944 -Force
```

- 恢复前逐项校验 `SHA256SUMS`，任一文件缺失或哈希不符直接拒绝
- 要求 `SkryxServe` / `SkryxShield` 服务与 API、shield 端口均已停止
- 使用 `pg_restore --clean --if-exists --no-owner` 覆盖恢复；证据 zip 解压回证据目录
- `config.yaml` 不自动覆盖，备份目录中的副本供人工核对
- 恢复后依次执行 `skx.ps1 check`、`scanner.exe migrate`、`skx.ps1 start`，再抽查证据哈希可打开

### 升级与回滚

1. 停止服务：`skx.ps1 stop`，如使用系统服务则先 `service uninstall` 或 `sc.exe stop SkryxServe SkryxShield`
2. 备份：`skx.ps1 backup`
3. 替换二进制与管理端产物（`scanner-engine\scanner.exe`，控制台已内嵌）
4. 执行迁移：`scanner-engine\scanner.exe migrate`
5. 启动并冒烟：`skx.ps1 start`、`skx.ps1 status`、登录控制台核对关键页面

回滚：停止服务 → 恢复备份 → 换回旧二进制 → `migrate` 校验通过 → 启动；禁止在未备份的情况下执行迁移。

## 十五、可观测性与告警

### 指标

- 控制面：`GET /metrics`（Prometheus 文本，仅回环），包含 HTTP 请求数与延迟、运行任务、发现数、证据占用、OAST 回调、队列积压、连接池状态、告警数量与防护数据面可达性
- 数据面：shield 管理口 `/metrics`（需要 `Authorization: Bearer <token>`）
- 控制台「系统设置」展示同一份指标快照与告警状态，来源为 `/api/system/metrics` 与 `/api/system/alerts`

### 告警与 dead-man

| 配置项 | 说明 | 默认 |
| --- | --- | --- |
| `ALERT_ENABLED` | 是否启用周期评估 | true |
| `ALERT_INTERVAL_SECONDS` | 评估间隔，5-300 秒 | 30 |
| `ALERT_WEBHOOK_URL` | 告警与恢复通知的 webhook | 空（只写日志） |
| `ALERT_DEADMAN_URL` | 每轮发送心跳的地址 | 空（关闭） |
| `ALERT_SHIELD_REQUIRED` | 数据面从未可达时是否也告警 | false |
| `ALERT_QUEUE_BACKLOG` | 队列积压阈值 | 1000 |
| `ALERT_EVIDENCE_QUOTA_BYTES` | 证据占用配额告警阈值 | 20 GiB |

内置规则：`shield_unavailable`、`shield_reload_failed`、`queue_backlog`、`evidence_quota` 为持续型，恢复时发送 `resolved`；`shield_event_dropped`、`db_pool_exhausted` 为事件型，只通知一次，避免持续丢弃时刷屏。

webhook payload 为 `{rule,status,summary,details,occurred_at}`；dead-man 心跳为 `{component,timestamp,alerts_firing}`。未配置 webhook 时告警写入结构化日志（`触发告警` / `告警恢复`）。

### 审计归档

```powershell
.\scanner-engine\scanner.exe audit archive -before-days 90 -out .\data\audit-archive
```

- 导出 `audit-<时间戳>.ndjson`（含 `payload_hex`、`prev_hash_hex`、`hash_hex`）与同名 `.sha256` 校验文件
- 同时在区间末端写入审计锚点，`skryx audit verify` 会校验锚点与链
- 当前版本不自动删除审计事件；保留期清理必须在核对归档文件与锚点后人工执行

## 十六、安全加固

- 扫描引擎 API 与代理默认仅监听 `127.0.0.1`，不要直接暴露到公网
- 管理后台启用登录认证，首次使用需创建唯一管理员账户
- 数据库默认使用 `postgres` 账号，适合个人单机部署；如需开放到局域网，建议改用独立低权限账号
- `.env.local`、CA 私钥与报告文件已被 git 忽略，妥善保管
- 控制面、被动代理与出站代理只允许回环绑定；公网暴露由后续 shield 数据面承担
