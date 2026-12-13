# Skryx 本地原生部署指南

## 一、前置依赖

### 必需组件

| 组件 | 版本要求 | 用途 | 安装方式 |
|------|----------|------|----------|
| Go | 1.21+ | 扫描引擎构建与运行 | [go.dev/dl](https://go.dev/dl/) |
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
start.bat / start-native.sh
        │
        ├── PostgreSQL        :5432   平台数据
        ├── scanner-engine    :8082   API
        │                     :8083   被动代理
        │                     :8775   SQLMap API（子进程）
        └── dashboard         :4000   管理后台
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
| `DASHBOARD_PORT` | 管理后台端口 | 4000 |
| `NUCLEI_PATH` / `KATANA_PATH` | 外部引擎二进制路径 | ./bin/*.exe |
| `NUCLEI_TEMPLATES_DIR` | 自定义模板目录 | ./templates/custom |
| `REPORT_RETENTION` | 报告保留数量 | 200 |

数据库口令只写入 `.env.local`，不得写入配置文件或代码。

## 四、数据库初始化

确保 PostgreSQL 已启动，然后执行管理脚本的 `[2] Init Databases`（Windows）或：

```bash
./start-native.sh init
```

脚本会创建 `PG_DB` 指定的数据库。首次启动扫描引擎时自动建表：

- `scanner.scan_tasks` / `scanner.scan_results`
- `scanner.scan_reports` / `scanner.proxy_flows`
- `scanner.admin_users` / `scanner.admin_sessions` / `scanner.auth_audit_logs`
- `public.river_*` 任务队列表

## 五、Windows 部署

```bat
start.bat
```

主菜单能力：

| 选项 | 说明 |
|------|------|
| `[1] Check Environment` | 检查 Go、Node、npm、Python、psql、curl |
| `[2] Init Databases` | 创建 PostgreSQL 数据库 |
| `[3] Start All Services` | 串行启动数据库，并行启动扫描引擎与管理后台 |
| `[4] Stop All Services` | 停止守护进程与应用服务 |
| `[5] Restart All` | 停止并重新启动 |
| `[6] Single Service` | 单独启动/停止扫描引擎、管理后台或 SQLMap |
| `[7] Service Status` | 端口监听与健康探测 |
| `[8] View Logs` | 实时查看扫描引擎、后台、SQLMap 日志 |
| `[9] Build Project` | 构建扫描引擎与管理后台 |
| `[10] Clean Environment` | 清理构建产物、日志与 PID |

启动成功后自动拉起 `guard.bat`，每 30 秒检查扫描引擎、管理后台、SQLMap 与 PostgreSQL 状态，扫描引擎或后台异常退出时自动重启。

## 六、Linux 部署

```bash
chmod +x start-native.sh register-service.sh

./start-native.sh check     # 环境检查
./start-native.sh init      # 初始化数据库
./start-native.sh start     # 启动全部服务
./start-native.sh status    # 查看状态
./start-native.sh logs      # 查看日志
./start-native.sh stop      # 停止服务
```

注册 systemd 服务：

```bash
sudo ./register-service.sh
sudo systemctl start skryx-scanner skryx-dashboard
```

## 七、访问端口

| 服务 | 地址 |
|------|------|
| 管理后台 | http://localhost:4000 |
| 扫描引擎 API | http://127.0.0.1:8082 |
| 被动代理 | http://127.0.0.1:8083 |
| SQLMap API | http://127.0.0.1:8775（由扫描引擎管理） |
| PostgreSQL | localhost:5432 |

## 八、被动代理 HTTPS

1. 生成 MITM CA：

```powershell
cd scanner-engine
.\scanner.exe -generate-ca
```

2. 重启扫描引擎。
3. 在管理后台「被动代理」页面下载 CA 证书，安装到浏览器或系统信任根。
4. 将浏览器代理指向 `127.0.0.1:8083`。

未安装 CA 时，HTTPS 仅记录 CONNECT 隧道条目，不解析正文。

## 九、构建与发布

```powershell
# 增量构建
.\start.bat   # 选择 [9] Build Project -> [2]

# 全量清理构建
.\start.bat   # 选择 [9] Build Project -> [1]
```

构建产物：

- 扫描引擎：`scanner-engine/scanner.exe`
- 管理后台：`dashboard/dist`
- 模板索引缓存：`scanner-engine/.cache/templates-index.json`

模板库更新时替换 `scanner-engine/templates/nuclei-templates-10.5.4` 目录并重启扫描引擎，索引会根据文件指纹自动重建。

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
netstat -ano | findstr :4000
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

## 十二、安全加固

- 扫描引擎 API 与代理默认仅监听 `127.0.0.1`，不要直接暴露到公网
- 管理后台启用登录认证，首次使用需创建唯一管理员账户
- 数据库默认使用 `postgres` 账号，适合个人单机部署；如需开放到局域网，建议改用独立低权限账号
- `.env.local`、CA 私钥与报告文件已被 git 忽略，妥善保管
- 修改 `BIND_HOST` 前，确保已完成管理员初始化并配置好 `AUTH_ALLOWED_HOSTS` 与 `AUTH_ALLOWED_ORIGINS`
