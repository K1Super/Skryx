# Skryx 攻防一体平台生产方案

| 项目 | 内容 |
| --- | --- |
| 文档版本 | v1.1 |
| 状态 | 已批准；P0/P1 已实施，P2 数据面基础能力已实施，剩余项见 0.1-0.3 |
| 适用范围 | Skryx 全平台（进攻侧、防护侧、共享内核、交付体系） |
| 决策依据 | 用户已确认：反向代理 WAF、完整利用链、Coraza + OWASP CRS、允许公网接入 |
| 约束基线 | 单机、原生进程、不使用容器、单 PostgreSQL、单管理员、PowerShell 7 统一入口 |
| 评审方式 | 架构/红队、WAF/安全合规、数据/SRE、前端/交付四组独立评审；记录见第 17 章 |

---

## 0. 结论与执行门禁

Skryx 的目标形态不是“扫描器旁边加一个 WAF”，而是一套以授权为边界、以漏洞知识模型为同源内核、以证据链为交付物、以闭环验证为质量判据的 Web 攻防一体化平台。

本方案经四组独立评审后按 P0 意见完成修订。修订重点：外置工具的授权强制、迁移自举、事件容量与丢失策略、Coraza 实例生命周期、管理面公网暴露、证据引用计数、前端信息架构与契约时序。

三条不可妥协的红线：

1. 进攻能力必须绑定授权域，授权校验在服务层与统一出站层双重执行，外置工具同样不能绕过。
2. 防护数据面与控制面进程隔离，默认观测模式，阻断显式开启；公网只开数据面，管理面永不监听非回环。
3. 所有攻击结论必须可复现，所有防护结论必须可回归；没有证据链的“发现”和没有回放验证的“防护”都不算交付。

执行门禁：本方案批准前不写业务代码；批准后从 P0 开始，每阶段通过第 15 章验收后才能进入下一阶段。

### 0.1 P0 实施状态

| 项 | 状态 |
| --- | --- |
| `skryx serve/shield/migrate/audit/version` 命令骨架 | 已完成 |
| 认证表版本化、移除运行时 DDL 与自动迁移 | 已完成 |
| 审计哈希链、`skryx audit verify`、认证审计自动清理移除 | 已完成 |
| serve 强制回环、空 Host 拒绝、可信代理、会话空闲超时 | 已完成 |
| 资产、授权、审批表与 API；任务强制绑定 active 授权 | 已完成；利用审批执行流程在 P1 |
| 统一出站代理；katana、nuclei、目标探测强制走代理 | 已完成；sqlmap 适配器在 P1 |
| 任务行与 River 消息同事务写入 | 已完成 |
| 控制台 `go:embed`、SPA 回退、缓存头、生产移除 `vite preview` | 已完成 |
| Kill Switch API 与活动任务取消 | 已完成 |
| OpenAPI 3.1 契约文件 | 已完成；前端类型由契约生成并纳入 CI 校验 |
| 统一错误信封 `{error:{code,message,request_id}}` | 已完成 |
| `skx.ps1` 的 `guard → watch` 重命名、`service`/`restore` 子命令 | 重命名已完成；`service`/`restore` 属 P4 |
| 存量真实数据库迁移演练 | 未执行；仅在临时测试库验证 |

### 0.2 P1 实施状态

| 项 | 状态 |
| --- | --- |
| 验证器框架与 SQLi/XSS/SSRF/RCE 内置验证器 | 已完成；文件读取/上传/认证绕过依赖审批后的 S2/S3 流程 |
| OAST 令牌、DNS/HTTP 收集器、回调关联 | 已完成；默认回环监听，公网区域委托未启用 |
| 证据链（内容寻址、引用计数、pinned、受控下载） | 已完成 |
| 一次性审批（nonce、范围哈希、限制上限） | 已完成；利用执行侧接入进行中 |
| 迁移 `000005_attack_evidence` | 已完成；临时测试库 up 通过 |
| 受控利用（SQLMap 外部适配器、原生 DSL） | 已完成；S2 SQLMap 有界读取与原生 DSL（request/extract/compare/oast_wait），S3 仅 sqlmap_os 只读命令白名单 |
| SQLMap 全局危险开关删除 | 已完成；API/代理层永久拒绝高危选项，仅审批后的受控利用可执行 |
| 前端验证历史、审批管理、进攻域 hooks | 已完成 |
| SSE 实时事件（数据库 NOTIFY + Last-Event-ID 续传） | 已完成 |
| 前端 `/offense` 信息架构迁移与旧路径重定向 | 已完成 |
| 前端筛选统计与发现详情独立路由 | 已完成；`/findings/stats` 聚合端点，发现详情拆为 `/offense/findings/:id` |
| 请求重放工作台 | 已完成；仅 GET/HEAD/OPTIONS，授权范围校验，响应 256KB 上限并写入证据链，敏感头脱敏 |
| 会话与多步流程 | 已完成；扫描任务级登录流程（共享 Cookie、变量提取、同源约束）与原生 DSL 会话复用 |

### 0.3 P2 实施状态

| 项 | 状态 |
| --- | --- |
| 迁移 `000008_shield_core` | 已完成；策略、站点、域名、规则版本与分区事件表，临时库 up 通过 |
| 站点、策略管理 API 与域名归属验证 | 已完成；HTTP 文件与 DNS TXT 两种验证方式 |
| shield 数据面基础能力 | 已完成；Host 路由、反向代理、转发头重写、请求限额、速率限制、事件采样、本地管理令牌 |
| 防护站点前端 | 已完成；站点接入、域名验证、观察/阻断切换与审计 |
| Coraza + CRS、规则快照热加载与自检 | 已完成；CRS v4.25.0，观察/阻断、自检失败回滚旧实例、规则版本记录与命中事件 |
| 防护事件查询与前端 | 已完成；游标分页、规则详情与站点/处置筛选 |
| TLS/ACME、公网接入校验、指标与基准 | 已完成；HTTPS 数据口与严格 SNI（未知/未验证域名握手拒绝）、静态证书与 ACME（HostPolicy 仅限已验证 acme 站点）、HTTP 301 跳转与 ACME 例外、公网启动前置校验、管理口 `/metrics` 与基准回填 |

### 0.4 P3 实施状态

| 项 | 状态 |
| --- | --- |
| 迁移 `000009_loop_closure` | 已完成；提案表、规则 ID 序列（990100-990989）与 NOTIFY，临时库 up 通过 |
| 提案生成与编译诊断 | 已完成；按 CWE 选择 CRS 路径阈值收紧或参数级虚拟补丁，Coraza 逐条编译返回行号/错误码/建议，失败回退 draft |
| 提案状态机与 API | 已完成；生成、查询、重新编译、驳回与审计；observe/active/retired 迁移在 P3-2 落地 |
| 前端闭环域（提案） | 已完成；提案列表、详情、规则与诊断展示、生成、编译与驳回；部署/回放/晋级/回滚在 P3-2 补齐 |
| 回放样本与判定 | 已完成；攻击样本来自 finding 或批量导入，业务样本来自事件抽样；仿真回放不触达上游；门槛 100/500 与 95%/0.1%，连续两次通过才可晋级 |
| 部署、晋级、回滚与虚拟补丁注入 | 已完成；observe/active 规则注入 WAF，observe 降级为只记录，缓存签名驱动热重建，回滚在下一次热加载生效 |
| 覆盖率报表与闭环统计视图 | 已完成；`/shield/loop/stats` 聚合防护覆盖率、验证覆盖率、有效率与误报率，按 CWE 与站点拆分；前端新增「闭环覆盖」页 |

### 0.5 P4 实施状态

| 项 | 状态 |
| --- | --- |
| 系统服务托管 | 已完成；Windows SCM（`skryx service install/uninstall/status`）与 systemd unit，服务日志重定向与失败自动重启 |
| 备份、恢复与升级回滚 | 已完成；`skx.ps1 backup/restore`，数据库 dump、证据打包、脱敏快照与 SHA-256 清单 |
| 控制面指标、告警与 dead-man | 已完成；`/metrics`、`/system/metrics`、`/system/alerts`，6 条内置规则与 webhook/心跳通知 |
| 审计归档 | 已完成；`skryx audit archive` 导出 NDJSON 与校验文件并写入锚点，不自动删除事件 |
| 发布包与许可证 | 已完成；`scripts/release.ps1` 生成带 SHA-256 清单的发布包，`LICENSES/THIRD_PARTY.md` 与 `NOTICE` 随包分发 |
| 依赖漏洞扫描 | 已完成；`toolchain go1.26.12`、x/net 0.64.0、x/crypto 0.60.0，govulncheck 无漏洞 |
| WAF 绕过语料与规则回归 | 已完成；`TestWAFBypassCorpus` 覆盖编码/大小写/注释/正文变体与业务防误报，PL1 命令注入已知局限显式记录 |
| API 级端到端与验收回填 | 已完成；`TestLoopClosureEndToEnd` 覆盖登录→提案→样本→部署→两次回放→晋级→覆盖率统计，使用临时库与本地仿真数据面 |

---

## 1. 定位、目标与非目标

### 1.1 定位

单机自托管的 Web 攻防一体化验证平台，面向个人安全研究与小团队授权测试：

- 进攻侧：对授权资产执行资产发现、模板检测、真实验证、受控利用与证据固化。
- 防护侧：以反向代理 WAF 接入真实站点，执行检测、观测、阻断与事件留存。
- 闭环：把进攻侧发现的漏洞转化为防护规则，用进攻侧流量回放验证规则有效性，收敛误报后提升为阻断。

### 1.2 目标

| 目标 | 可判定标准 |
| --- | --- |
| 真实攻击能力 | 对授权靶场完成 SQLi、XSS、RCE、SSRF、文件读取、文件上传的可复现验证与受控利用 |
| 真实防护能力 | 受保护站点在观测模式零业务阻断，在阻断模式拦截 OWASP Top 10 攻击样本 |
| 攻防闭环 | 一条漏洞从发现、规则生成、观测部署、回放验证到阻断生效，全链路可复现 |
| 生产可运维 | 单机可安装、可升级、可回滚、可备份恢复、可观测、可审计 |
| 质量可验证 | 核心域测试覆盖率 ≥ 80%，关键路径有集成测试与性能基准，质量门禁全绿 |

### 1.3 非目标

- 不做容器化、Kubernetes、服务网格。
- 不做多租户 SaaS、计费、组织权限体系。
- 不做分布式扫描集群、跨机任务调度。
- 不做完整后渗透、持久化、横向移动、C2、凭据窃取。
- 不做网络层、主机层、云原生攻击面；范围限定 Web 与 HTTP API。
- 不做 DDoS 清洗、CDN、抗封禁；公网防护只覆盖应用层。
- 不做主机 RASP、应用内 SDK 探针。

---

## 2. 现状基线与差距

| 维度 | 现状 | 差距 | 证据 |
| --- | --- | --- | --- |
| 进攻链路 | katana 爬取 + nuclei 模板匹配 + 结果入库 | 无验证器、无带外回连、无受控利用、无证据链 | `internal/scan/worker.go` |
| 授权边界 | 任务级路径前缀过滤 | 无资产台账、无授权有效期、无审批、外置工具无统一出站约束 | `internal/scan/scope.go`、`internal/crawler`、`internal/nuclei` |
| 漏洞模型 | 结果表有 CWE、CVSS、confidence 字段 | 无统一知识模型，无法与防护规则关联 | `models/models.go` |
| 防护能力 | 仅采集目标是否疑似有 WAF | 无流量入口、规则引擎、事件、处置 | `models/models.go` |
| 数据模型 | 任务、结果、代理流量、报告四类表 | 缺资产、授权、证据、站点、规则、事件、提案 | `internal/store/migrations/000001_init.up.sql` |
| 认证存储 | 管理员、会话、认证审计由运行时 DDL 创建，绕过 golang-migrate | 与版本化迁移冲突，迁移与启动顺序不可控 | `internal/auth/store.go` |
| 利用通道 | 内嵌 SQLMap 源码 + 交互控制台 | 无授权绑定、无危险动作审批、无审计；GPL 源码随仓库分发 | `internal/sqlmap`、`scanner-engine/sqlmap` |
| 启动托管 | `skx.ps1` 以 `guard` 子命令运行自动重启守护，生产前端用 `vite preview` 常驻 | 新防护进程命名冲突；生产依赖 Node 运行时 | `scripts/skx.ps1` |
| 前端结构 | 11 条路由、9 个业务页面 + 2 个 SQLMap 页面、7 个导航项；漏洞已收敛为单页三段 | 缺资产、授权、防护、闭环信息架构 | `dashboard/src/routes/index.tsx`、`dashboard/src/App.tsx` |

---

## 3. 目标架构

### 3.1 逻辑架构

```
┌──────────────────────────────────────────────────────────────┐
│              管理控制台（React，构建产物内嵌 serve）           │
└──────────────────────────────┬───────────────────────────────┘
                               │ /api/v1（仅回环）
┌──────────────────────────────▼───────────────────────────────┐
│  控制面 skryx serve                                           │
│  API · 会话认证 · 任务编排（River）· 扫描 worker · 报告         │
│  内嵌控制台 · 统一出站代理（egress）                           │
└───────┬──────────────────┬──────────────────┬────────────────┘
        │                  │                  │
┌───────▼────────┐ ┌───────▼────────┐ ┌───────▼────────────────┐
│ 进攻域 offense │ │ 共享内核 shared │ │ 防护域 shield          │
│ 资产/授权      │ │ 漏洞知识模型    │ │ 站点/策略/规则         │
│ 检测/验证/利用 │ │ 证据/审计/OAST  │ │ 反代/检测/事件/闭环    │
└───────┬────────┘ └───────┬────────┘ └───────┬────────────────┘
        │                  │                  │
        └──────────────────┼──────────────────┘
                           │
                 ┌─────────▼─────────┐
                 │   PostgreSQL 15+   │
                 │ scanner/shared/shield│
                 └───────────────────┘

┌──────────────────────────────────────────────────────────────┐
│  防护数据面 skryx shield（独立进程）                           │
│  公网 80/443 → 限额 → 归一化 → Coraza + CRS → 虚拟补丁 → 上游  │
│  管理口 127.0.0.1:8084 ← serve 本地令牌                        │
└──────────────────────────────────────────────────────────────┘
```

控制面与数据面分离的原因：扫描与利用任务会产生高并发出站流量和大量证据写入，防护数据面必须在扫描任务失控时仍然稳定；两者共享数据库，但进程生命周期独立。

### 3.2 进程、端口与托管

| 进程 | 职责 | 监听 | 公开条件 |
| --- | --- | --- | --- |
| `skryx serve` | 控制 API、内嵌控制台、任务队列、扫描 worker、被动代理、出站代理 | API `127.0.0.1:8082`，被动代理 `127.0.0.1:8083`，出站代理 `127.0.0.1:8085` | 永不监听非回环 |
| `skryx shield` | 防护数据面与管理口 | 数据面 `0.0.0.0:80/443`，管理口 `127.0.0.1:8084` | 管理员已初始化、TLS 已配置、至少一个域名已验证 |
| `skryx migrate` | 数据库迁移 | 无监听 | 仅命令行执行 |
| `skryx audit` | 审计链校验与归档 | 无监听 | 仅命令行执行 |
| `skryx version` | 版本输出 | 无监听 | 无 |

关键不变量：

- 控制面与管理口永不监听非回环地址；远程管理只能通过 SSH 隧道、VPN 或本机操作，不提供公网管理台。
- 防护数据面与管理口使用不同 listener；管理口只接受 serve 的本地令牌，不接受浏览器会话。
- 生产环境控制台静态产物通过 `go:embed` 内嵌 serve，`vite preview` 只用于开发调试，不作为生产托管方式。
- 控制台路由：`/api/*` 走 API，其余路径 SPA fallback 到 `index.html`；带哈希静态资源 `Cache-Control: immutable`，`index.html` 不缓存。
- 现有 `skx.ps1 guard` 是自动重启守护进程，与新防护进程 `shield` 命名分离；P0 将守护子命令改名为 `watch`，`guard` 名称不再复用。

### 3.3 分层与依赖方向

```
cmd/skryx
  └── internal/app（组合根）
        ├── internal/api（控制面接口层）
        ├── internal/shieldapi（防护管理接口层）
        ├── internal/offense（进攻域）
        ├── internal/shield（防护域）
        ├── internal/shared（知识、证据、审计、OAST、授权契约）
        ├── internal/egress（统一出站策略与代理）
        └── internal/platform（配置、日志、存储、队列、HTTP 客户端、指标）
```

规则：

- 接口层只做协议转换、校验、鉴权与错误映射，不承载业务规则。
- 领域层不导入接口层，不直接依赖具体数据库实现；通过端口接口注入。
- 平台层只提供通用能力，不反向依赖领域层。
- 共享契约放 `internal/shared` 叶子包，禁止把多域状态打包成全局上下文传递。
- 单文件有效代码 ≥ 800 行只允许同职责改动，≥ 1200 行必须先拆分或书面豁免；同层目录 ≥ 20 个源文件且跨 3 个领域时按领域分组。

### 3.4 关键数据流

进攻流：

```
创建任务 → 校验授权 → 事务入队 → 出站代理授权校验 → 侦察/检测
        → finding → 验证器（S1）→ 证据固化 → 人工确认
        → 受控利用申请 → 一次性确认 → 出站代理放行 → 证据链 → 报告
```

防护流：

```
客户端 → shield 数据面 → 连接/头部/正文限额 → 归一化 → 规则评估
      → 处置（allow/log/block/rate-limit）→ 出站头重写 → 上游
      → 可选响应检查 → 异步事件 → 分区表 / 指标
```

闭环流：

```
finding → 规则提案 → 编译诊断 → 静态校验 → 观测部署
        → 攻击样本回放 + 业务样本回放 → 指标评估
        → 误报收敛 → 阻断部署 → 回归复测 → 覆盖率更新
```

---

## 4. 技术栈决策

### 4.1 选型原则

- 单二进制、低运维、强类型、可测试优先。
- 不为了“看起来先进”引入额外中间件；单机场景下 PostgreSQL 承担队列、事件、配置与检索。
- 新依赖必须通过许可证、维护状态、安全记录、体积四项审查。
- 开发阶段不保留旧版本兼容层；结构变更与行为变更分开验证。

### 4.2 保留与升级

| 领域 | 选型 | 版本基线 | 决策 |
| --- | --- | --- | --- |
| 语言 | Go | 1.26 | 保留；单二进制与高并发数据面最合适 |
| 路由 | chi v5 | 5.x | 保留；贴近标准库，中间件生态足够 |
| 数据库驱动 | pgx v5 | 5.x | 保留；连接池、COPY、类型支持优于 database/sql |
| 任务队列 | River | 0.51.x | 保留；事务性入队，避免引入 Redis/Kafka |
| 配置 | koanf | 2.x | 保留；默认值 < config.yaml < .env.local < 环境变量 |
| 日志 | zap | 1.26 | 保留；结构化日志 |
| 迁移 | golang-migrate | 4.x | 保留；内嵌迁移文件，迁移只由 CLI 执行 |
| 被动代理 | martian v3 | 3.3.x | 保留并隔离；维护活跃度不足，P4 评估替换，不阻塞主线 |
| 前端框架 | React + TypeScript | 18.2 / 5.3 | 保留；不升级 React 19 |
| 组件库 | Ant Design | 5.12 | 保留；定制主题，不引入第二套组件库 |
| 服务端状态 | TanStack Query | 5.108 | 保留；不引入 Redux/Zustand |
| 图表 | ECharts | 5.4 | 保留；按需加载，控制包体 |
| 构建 | Vite | 5.x | 保留；升级大版本需单独批准 |

### 4.3 新增依赖

| 依赖 | 用途 | 许可证 | 引入阶段 | 审批 |
| --- | --- | --- | --- | --- |
| `github.com/corazawaf/coraza/v3` | WAF 规则引擎内核 | Apache-2.0 | P2 | 待批准 |
| OWASP CRS v4 规则文件 | 基线防护规则集 | Apache-2.0 | P2 | 待批准 |
| `github.com/miekg/dns` | OAST DNS 回调服务 | BSD-3-Clause | P1 | 待批准 |
| `github.com/prometheus/client_golang` | 指标暴露 | Apache-2.0 | P1 | 待批准 |
| `golang.org/x/sys/windows/svc` | Windows 服务托管 | BSD-3-Clause | P4 | 待批准；x/sys 已存在 |
| `golang.org/x/crypto/acme/autocert` | 公网站点证书自动签发 | BSD-3-Clause | P2 | 待批准；x/crypto 已存在 |
| `staticcheck` | 静态检查 | MIT | P0 | 开发工具 |
| `openapi-typescript` | 生成前端 API 类型 | MIT | P0 | 开发依赖 |
| `Playwright` | 无头端到端测试 | Apache-2.0 | P1 | 开发依赖 |

许可证义务：

- 嵌入 OWASP CRS 与 Coraza 时，发布包必须包含 `LICENSES/` 与 `NOTICE`，保留 Apache-2.0 归属与变更说明。
- SQLMap 为 GPLv2，不再随仓库与发布包分发；改为用户自行安装的受控外部适配器。仓库历史中已存在的 GPL 源码在首次公开发布前必须完成清理，并由用户确认既往分发范围。
- Nuclei、katana 为外部二进制，启动时校验版本与 SHA-256，禁止自动更新。

### 4.4 明确不引入

| 候选 | 拒绝理由 |
| --- | --- |
| Docker / Kubernetes | 与单机原生进程约束冲突 |
| Redis / Kafka / RabbitMQ | 单机规模下 PostgreSQL + River 足够，多一个中间件多一份故障面 |
| Elasticsearch | 事件按命中全留、通过采样后，PG 分区表可控；引入后运维成本不成比例 |
| Envoy / Nginx / Traefik | shield 自身就是数据面，多一层代理增加延迟与配置漂移 |
| Caddy | autocert 可在进程内完成，无需额外常驻进程 |
| GraphQL | REST + OpenAPI 足够，GraphQL 增加授权与限流复杂度 |
| 服务网格 / gRPC | 两进程共享 PG，管理接口走回环 HTTP，不需要 RPC 框架 |
| 控制面 WebSocket | 实时更新用 SSE + 轮询回退；数据面 WebSocket 升级透传见 8.1 |
| 前端微前端 / 全局状态框架 | 单管理台，按 feature 分目录即可 |

### 4.5 版本矩阵核实

P0 第一项任务必须核实并锁定以下兼容矩阵，写入 `docs/design/version-matrix.md` 并在 CI 校验：

- Go 1.26 与 chi、pgx、River、Coraza、CRS 的最低版本要求。
- Coraza v3 与 CRS v4 的 SecLang 兼容范围、可用 directive、规则条数基线。
- React 18、AntD 5、Vite 5、TypeScript 5.3、Vitest 3 的锁文件一致性。
- PostgreSQL 15 的分区、BRIN、`pg_advisory_xact_lock`、`UNNEST` 批量写入行为。

---

## 5. 数据模型与迁移

### 5.1 Schema 划分

| Schema | 职责 |
| --- | --- |
| `scanner` | 进攻域：现有任务、结果、代理流量、报告，以及新增资产、授权、证据、验证、利用、OAST |
| `shared` | 漏洞知识模型、审计链、幂等键、系统设置 |
| `shield` | 站点、策略、规则集、规则版本、事件、闭环提案、回放、证书 |

不执行 `scanner → offense` 的 schema 重命名。原因：现有 golang-migrate 记账表、认证运行时 DDL 与 47 处硬编码 `scanner.` SQL 会被同时破坏，收益仅为命名美观，风险不成比例。领域包命名为 `internal/offense`，schema 名作为历史实现细节保留，P4 再评估表级重命名。

### 5.2 迁移自举与职责

现状问题：`store.New` 每次启动自动迁移，认证模块用运行时 DDL 创建 `admin_users`、`admin_sessions`、`auth_audit_logs`，完全绕过 golang-migrate；迁移记账表位于 `scanner.schema_migrations`。

修订方案：

1. 新增幂等迁移 `000002_auth_baseline`，以 `CREATE TABLE IF NOT EXISTS` 固化现有认证表结构；验证与现有运行时 DDL 完全一致后，删除认证模块中的建表语句。
2. `serve` 与 `shield` 启动时只校验 `schema_migrations` 版本；版本落后直接退出并提示执行 `skryx migrate`，不再自动迁移。
3. `skryx migrate` 是唯一迁移入口；迁移前后自动备份检查点，失败回滚由备份恢复完成。
4. 迁移记账表保留在 `scanner`，不移动、不重命名；任何迁移禁止执行 schema 重命名。
5. 新增迁移：`000003_shared`、`000004_attack_core`、`000005_shield_core`；全部前向迁移，附 down 脚本与空库/存量库演练。
6. P0 同时删除 `internal/auth` 中按时间自动删除认证审计的循环；历史认证审计只归档、不删除，后续由 `skryx audit` 统一处理。

### 5.3 核心表

`shared.vuln_classes`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `id` | text PK | 如 `CWE-89` |
| `name` | text | 漏洞类名称 |
| `owasp` | text[] | OWASP 分类 |
| `capec` | text[] | CAPEC 映射 |
| `severity` | text | 基线严重度 |
| `web_relevant` | boolean | 是否属于 Web 范围 |
| `verify_supported` | boolean | 是否存在验证器 |

`shared.audit_events`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `seq` | bigint identity PK | 单调序号 |
| `id` | uuid UNIQUE | 事件 ID |
| `occurred_at` | timestamptz | 发生时间 |
| `actor` | text | 操作者 |
| `action` | text | 动作标识 |
| `resource_type` / `resource_id` | text | 资源 |
| `authz_id` | uuid | 关联授权 |
| `client_ip` | inet | 来源 |
| `detail` | jsonb | 结构化详情，禁止凭据与正文 |
| `legacy` | boolean | 历史导入标记，不参与哈希链 |
| `prev_hash` | bytea UNIQUE | 前一条哈希 |
| `hash` | bytea | 本条哈希 |

写入规则：单写者事务内取 `pg_advisory_xact_lock`，按 `seq` 串行计算 `SHA-256(prev_hash || canonical_json(event))`；并发写者不得直接插入。`shared.audit_anchors` 保存归档段锚点，校验命令按锚点区间重算。历史 `auth_audit_logs` 以 `legacy=true` 导入，不接入新链；新链从一个明确创世锚点开始。

`shared.idempotency_keys`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `key` | text | 客户端幂等键 |
| `scope` | text | 接口范围 |
| `request_hash` | bytea | 请求摘要 |
| `response` | jsonb | 首次响应 |
| `created_at` / `expires_at` | timestamptz | 生命周期 |

主键 `(key, scope)`；同键不同请求哈希返回 409。

`scanner.assets`：`id`、`kind`（domain/ip/cidr/url）、`value`、`normalized`、`environment`、`tags`、`created_at`；唯一 `(kind, normalized)`。

`scanner.authorizations`：`id`、`asset_id`、`scope jsonb`（路径、端口、方法、`allowed_cidrs`、排除项）、`not_before`、`not_after`、`approved_by`、`document_ref`、`status`。执行侧只接受 `status='active'` 且当前时间在有效期内。

`scanner.approvals`：`id`、`subject_type`、`subject_id`、`action`、`scope_hash`、`limits jsonb`、`approved_by`、`approved_at`、`expires_at`、`nonce UNIQUE`、`used_at`。消费使用原子更新：

```sql
UPDATE scanner.approvals
SET used_at = now()
WHERE nonce = $1 AND used_at IS NULL AND expires_at > now()
RETURNING id;
```

没有返回行即拒绝执行，防止双击与并发重放。

`scanner.scan_tasks` 增加 `authz_id`（历史任务允许 NULL）；新建任务在服务层强制要求 active 授权，外置工具进程启动前再次校验。

任务创建与 River 入队必须使用 `InsertTx` 在同一事务内写入 campaign 行与 `river_job`，禁止先建任务再 `SetJobID` 的二次写入；验收包含“进程在两步之间崩溃不会产生有任务无 job”的恢复用例。

`scanner.scan_results` 作为 finding 存储，增加：

| 字段 | 说明 |
| --- | --- |
| `authz_id` / `asset_id` | 历史数据允许 NULL；新数据必须绑定 |
| `source` | scan / manual / verify / import / legacy |
| `cwe_id` | 知识类归一化 |
| `verification_state` | none / pending / verified / failed |
| `exploit_state` | none / approved / exploited / blocked |
| `dedupe_key` | 去重键 |
| `first_seen` / `last_seen` | 生命周期 |

历史结果迁移为 `source='legacy'`、`authz_id=NULL`，不伪造 active 授权；历史 finding 只能查看与复测，复测必须新建授权任务。

`scanner.evidence_blobs` 与 `scanner.evidence_refs`

| 表 | 字段 | 说明 |
| --- | --- | --- |
| `evidence_blobs` | `sha256 bytea PK`、`media_type`、`size_bytes`、`storage_path`、`created_at` | 内容寻址，一份内容一行 |
| `evidence_refs` | `id uuid PK`、`blob_sha`、`owner_type`、`owner_id`、`retention_until`、`pinned` | 多引用计数；删除以引用归零为条件 |

删除任务在同一事务内检查引用计数，禁止按时间直接删除仍被报告或审计引用的证据。

`scanner.verifications`、`scanner.exploit_runs`、`scanner.oast_interactions` 按第 7 章实现。

`shield.sites`：`id`、`name`、`upstream_url`、`tls_mode`、`policy_id`、`mode`、`fail_mode`、`enabled`、`version`、`created_at`、`updated_at`。

`shield.site_hostnames`：`hostname text PK`、`site_id`、`verified_at`。域名唯一性由主键保证，Host/SNI 路由按此表查询，禁止用 `text[]` 承载路由键。

`shield.policies`：paranoia level、入站/出站异常阈值、请求体上限、速率上限、响应检查开关、规则排除项、版本。

`shield.rule_sets` / `shield.rules` / `shield.rule_versions`：规则集来源（crs/custom/virtual_patch）、SecLang 文本、CWE 标签、严重度、阶段、启用状态；版本表存 SecLang 摘要与 CRS 版本，不存不可序列化的编译对象。

`shield.events`：按小时范围分区，主键 `(occurred_at, id)`，`occurred_at` 建 BRIN；字段包含站点、请求 ID、客户端 IP、方法、路径、处置、入站/出站分数、命中规则、CWE、耗时、字节数、指纹、`sampled`、`sample_rate`、`detail`。`detail` 设字节上限与截断标记。

`shield.site_verifications`、`shield.loop_proposals`、`shield.replay_runs`、`shield.certificates` 按业务章节实现。

### 5.4 状态机

| 对象 | 状态迁移 |
| --- | --- |
| 任务 | `pending → running → completed / stopped / failed`；失败可按重试策略回到 `pending` |
| Finding | `new → verifying → verified → exploitable → fixed`；任一阶段可转 `false_positive` |
| 授权 | `active → expired`；`active → revoked` |
| 审批 | `pending → approved → consumed / expired / revoked` |
| 利用运行 | `pending_approval → approved → running → succeeded / failed / aborted` |
| 站点 | `draft → verifying → observe → block → disabled` |
| 规则提案 | `draft → compiled → observe → active → retired`；任一阶段可 `rejected` |
| 回放 | `running → passed / failed / inconclusive` |

状态迁移由领域服务守卫，接口层不得直接改状态字段；数据库对关键状态加 `CHECK` 约束，迁移脚本附状态迁移测试。

Finding 的 `status` 是唯一用于列表筛选与汇总的业务状态；`verification_state` 与 `exploit_state` 只是明细派生字段，不参与 Summary 统计。旧值映射：

| 旧 `status` | 新 `status` |
| --- | --- |
| `unverified` | `new` |
| `confirmed` | `verified` |
| `false_positive` | `false_positive` |
| `fixed` | `fixed` |

迁移在同一脚本内完成值改写与默认值调整；`verifying`、`exploitable` 只由新流程写入。

### 5.5 约束与索引

- `scanner.scan_results(authz_id)`、`(asset_id)`、`(task_id)`、`(status)`、`(cwe_id)` 建索引；列表查询改游标或覆盖索引。
- `scanner.proxy_flows(created_at)`、`(host)` 保留；新增 `retention_until`。
- `shield.events` 分区键 `occurred_at`，BRIN；`site_id`、`action`、`fingerprint` 建局部索引。
- `shield.site_hostnames.hostname` 主键；`sites.policy_id` 外键；`rules(rule_set_id, rule_id)` 唯一。
- 事件表不对 `site_id` 建外键，避免分区写入放大；由应用层保证站点存在。
- 所有高频列表使用游标分页；管理与配置列表保留 page + total。

### 5.6 保留、引用与备份一致性

| 数据 | 默认保留 | 方式 |
| --- | --- | --- |
| 通过事件 | 14 天，1% 采样 | 小时分区 Drop |
| 命中/阻断事件 | 14 天，全量 | 小时分区 Drop |
| 代理流量 | 7 天 | 定时清理，正文超限落证据库 |
| OAST 回调 | 30 天 | 定时清理 |
| 证据 | 365 天，被报告/审计引用时 pinned | 引用归零后清理 |
| 审计 | 365 天 | 归档并写锚点后清理 |
| 报告 | 200 份 | 沿用现有配置；引用证据保持 pinned |

删除前必须检查引用；报告快照保存证据 ID 与 SHA-256，备份必须包含证据正文，否则恢复后无法复核。

---

## 6. API 契约与信息架构

### 6.1 通用规则

- 统一前缀 `/api/v1`，JSON 请求与响应。
- 错误响应固定结构：`{"error":{"code":"...","message":"...","request_id":"..."}}`；P0 同步改造前端 `utils/request.ts` 与 401 拦截器，禁止出现文案退化。
- 创建类接口支持 `Idempotency-Key`；`/campaigns`、`/findings/{id}/exploit`、`/approvals/*` 必须强制。
- 分页二分：高频追加型列表（事件、代理流量、审计、OAST）用游标；管理型列表（资产、授权、任务、发现）保留 `page/page_size/total`，并新增 `/findings/stats`、`/shield/events/stats` 聚合端点。
- 分页改造必须端点与前端调用点同 PR 迁移；`ProxyPanel`、`TaskList`、`Reports` 等现有 `page_size/total` 调用点列入 P0 清单，禁止后端先改、前端后补。
- 更新类接口使用 `ETag` + `If-Match`；409 时前端保留用户输入、展示差异并提供刷新后重试，不得静默覆盖。
- 实时更新使用 SSE `/api/v1/stream`，支持 `Last-Event-ID`；断线回退到 5 秒轮询，不引入 WebSocket。
- OpenAPI 3.1 源文件 `docs/api/openapi.yaml` 在 P0 建立；前端类型由 `openapi-typescript` 生成，Go 侧用契约测试校验响应结构。
- 所有写操作记录审计；S2/S3 利用额外记录审批、目标、参数范围与结果。

### 6.2 端点清单

| 域 | 端点 | 说明 |
| --- | --- | --- |
| 认证 | `/auth/status` `/auth/setup` `/auth/login` `/auth/logout` `/auth/password` | 沿用现有语义，补 CSRF、空闲超时与限流 |
| 资产 | `/assets` `/assets/{id}` | 增删改查，page + total |
| 授权 | `/authorizations` `/authorizations/{id}` | 创建、吊销、查询 |
| 任务 | `/campaigns` `/campaigns/{id}` `/campaigns/{id}/stop` | 创建必须带 active 授权，事务入队 |
| 发现 | `/findings` `/findings/{id}` `/findings/{id}/status` `/findings/stats` | 支持筛选、排序、聚合 |
| 验证 | `/findings/{id}/verify` | 触发验证器 |
| 利用 | `/findings/{id}/exploit` `/approvals` `/approvals/{id}/approve` | 申请、一次性确认、执行 |
| 证据 | `/evidence/{id}` `/evidence/{id}/content` | 元数据与受控下载 |
| OAST | `/oast/interactions` | 游标分页 |
| 代理 | `/proxy/status` `/proxy/ca` `/proxy/flows` `/proxy/flows/{id}` `POST /proxy/flows/{id}/scan` `DELETE /proxy/flows` | 保留并纳入 P0 契约；从流量发起任务必须绑定 active 授权 |
| 防护站点 | `/shield/sites` `/shield/sites/{id}` `/shield/sites/{id}/verify` | serve 代理到 shield 管理口 |
| 策略 | `/shield/policies` `/shield/policies/{id}` | 版本化 |
| 规则 | `/shield/rule-sets` `/shield/rules` `/shield/rules/{id}` | 编译诊断结构化返回 |
| 事件 | `/shield/events` `/shield/events/{id}` `/shield/events/stats` | 游标分页与聚合 |
| 闭环 | `/shield/proposals` `/shield/proposals/{id}/deploy` `/shield/replay-runs` | 提案、部署、回放摘要 |
| 系统 | `/system/health` `/system/metrics` `/system/version` `/system/audit` `/system/kill-switch` `/stream` | 运维、审计、SSE、紧急停止 |

### 6.3 前端接口层

- `dashboard/src/lib/api` 统一封装 fetch、错误映射、请求 ID、取消与重试策略。
- 服务端状态全部走 TanStack Query；筛选、分页、选中项放 URL 或本地状态，不引入全局状态库。
- 生成类型与手写业务类型分离，禁止用 `any` 绕过契约。
- 长列表使用 TanStack Virtual；事件流按游标增量合并，避免全量刷新。

### 6.4 信息架构与路由映射

目标导航六域：总览、资产与授权、进攻、防护、闭环、报告与审计。

| 目标路由 | 页面 | 现有路由映射 | 处理 |
| --- | --- | --- | --- |
| `/` | 攻防总览 | `/` | 保留并扩展 |
| `/assets` | 资产列表 | 无 | 新增 |
| `/assets/authorizations` | 授权管理 | 无 | 新增 |
| `/offense/campaigns` | 任务列表 | `/scan/list`、`/scan/active` | 迁移 |
| `/offense/campaigns/new` | 新建任务 | `/scan/create` | 迁移 |
| `/offense/findings` | 漏洞工作台 | `/vulnerabilities` 及三个旧路径 | 迁移并保留重定向 |
| `/offense/findings/:id` | 发现详情与验证 | 现有页内视图 | 拆为路由页 |
| `/offense/templates` | 模板中心 | `/templates` | 迁移 |
| `/offense/proxy` | 被动代理 | `/proxy` | 迁移 |
| `/offense/exploit` | 受控利用 | `/sqlmap` | 合并为利用工作台 |
| `/offense/exploit/:id` | 利用运行详情 | `/sqlmap/tasks/:taskId` | 迁移 |
| `/shield/sites` | 防护站点 | 无 | 新增 |
| `/shield/events` | 防护事件 | 无 | 新增 |
| `/shield/rules` | 规则与版本 | 无 | 新增 |
| `/shield/proposals` | 闭环提案 | 无 | 新增 |
| `/reports` | 报告 | `/reports` | 保留 |
| `/audit` | 审计 | 无 | 新增 |
| `/settings` | 设置 | `/settings` | 保留 |

P0 交付路由映射、旧路径重定向清单，以及既有页面的错误结构与分页适配；P1 完成资产、进攻域迁移；P2 完成防护域；P3 完成闭环域。信息架构迁移不得与契约改造混在同一个 PR。

---

## 7. 进攻侧设计

### 7.1 能力分级

| 级别 | 能力 | 默认 | 确认 |
| --- | --- | --- | --- |
| S0 | 只读检测、指纹、爬取 | 开启 | 不需要 |
| S1 | 非破坏验证：布尔/时间盲注、OAST 回连、差分对比 | 开启 | 不需要 |
| S2 | 有界读取：限定行数/列数的数据读取、指定路径文件读取 | 关闭 | 单次一次性确认 |
| S3 | 状态变更：命令执行、文件上传、数据库写入 | 关闭 | 单次一次性确认 + 参数上限 |

单管理员模式下“审批”不是四权分立，而是绑定授权、限时、一次性的显式确认。该残余风险写入第 16 章，界面必须明确展示目标、能力、参数范围与过期时间。

### 7.2 统一出站层

这是本方案的最高优先级安全设计。katana、nuclei、sqlmap 都是独立进程，拥有自己的 HTTP 栈与重定向策略，Go 侧 RoundTripper 管不到它们。仅靠原生模块校验授权不成立。

设计：

- `skryx serve` 内运行出站代理 `127.0.0.1:8085`，支持 HTTP 与 CONNECT。
- 每个任务启动时生成一次性 `Proxy-Authorization` token，映射到任务、授权、允许的 CIDR、速率上限。
- 外置工具启动时强制注入代理参数与环境变量：katana/nuclei 使用 `-proxy`，sqlmap 使用 `--proxy`，同时设置 `HTTP_PROXY`/`HTTPS_PROXY`；子进程继承环境。
- 代理对每个请求与 CONNECT 目标执行：授权有效期、域名/路径匹配、DNS 解析、IP 网段策略、重定向目标复检、速率限制、审计记录。
- 原生验证器与利用模块复用同一 `internal/egress` 策略引擎，不各自实现校验。
- 外置工具版本白名单与参数模板固定；无法确认支持代理参数的工具不纳入支持范围。
- 私网策略：默认拒绝 `127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`、`fc00::/7`、`fe80::/10` 与云元数据地址；授权显式配置 `allowed_cidrs` 才放行，`environment=lab` 不构成隐式放宽。

验收必须包含：外置工具经代理访问非授权域名被拒、302 跳转到非授权域名被拒、DNS 解析到私网被拒、代理 token 过期被拒。

### 7.3 验证器框架

验证器是“漏洞类 → 验证步骤”的注册表，不把利用逻辑散落在扫描 worker 中：

```
Verifier interface {
    Class() string
    Verify(ctx, Finding, Scope) (VerificationResult, error)
}
```

内置验证器：

| 漏洞类 | 验证方式 | 证据 |
| --- | --- | --- |
| SQL 注入 | 布尔差分、时间延迟、OAST | 请求/响应快照、延迟序列 |
| XSS | 反射上下文探针、DOM 执行探针 | 响应片段、执行回连 |
| 命令执行 | OAST 回连、无害标记命令 | 回连记录、命令输出 |
| SSRF | OAST 回连、内网可达性差分 | 回连记录、响应差异 |
| 文件读取 | 指定无害路径读取、内容指纹 | 文件片段哈希 |
| 文件上传 | 标记文件上传与可访问性验证 | 上传响应、访问证据 |
| 认证绕过 | 登录前后差分、权限矩阵对比 | 状态码与响应体差异 |

验证器必须幂等、可重试、可取消；每次验证产生独立记录，证据按内容寻址存储并增加引用。

#### 7.3.1 会话与多步流程

- 扫描任务支持登录流程：GET/POST 请求步骤、正则提取变量、步骤间共享 Cookie；变量用 `{{name}}` 在后续步骤引用。
- 登录请求必须经任务出站代理执行，只允许同源路径或同源绝对 URL，跨源重定向直接拒绝。
- 登录成功后 Cookie 注入目标探测、katana 与 nuclei；原生 DSL 同样共享 Cookie Jar，支持“登录 → 提取 → 后续请求”。
- 任务快照中的登录正文与凭据类请求头脱敏保存，完整步骤只保留在队列执行参数中。

### 7.4 OAST 服务

- DNS 收集器基于 `miekg/dns`，HTTP 收集器基于标准库；独立 listener，默认回环，公网接入显式配置。
- 每个验证任务生成唯一 token 与子域名；回调写入 `oast_interactions`，按 token 关联 finding。
- DNS 只应答已配置的 OAST 区域，其他查询返回 REFUSED；关闭递归；限制响应大小与速率。
- 回调只存最小必要字段：协议、来源 IP、查询名、路径、时间、哈希；不代理任意流量。
- 公网 DNS 需要 53 端口与域名委托，部署前单独确认。

### 7.5 受控利用

- SQLMap 适配器：外部安装、版本与哈希校验、参数数组传递、超时、输出目录隔离；`SQLMAP_ALLOW_DANGEROUS` 全局开关在 P0 删除，P1 高危选项只由单次审批记录放行。
- 原生利用模块（S2）：步骤 DSL 为 YAML，步骤类型固定为 request / extract / compare / oast_wait，不允许嵌入脚本；请求逐条经过授权校验，重定向目标逐跳复核。
- S3 只读命令：sqlmap_os 仅开放 os_cmd，命令必须同时命中内置只读白名单与审批 `allowed_commands`；exec / read_file / upload 步骤继续硬阻断。
- 限制：每任务最大请求数、最大运行时长、并发上限、全局出站 QPS；超限终止并记录。
- 硬阻断：破坏性 SQL、无 WHERE 删除、写系统目录、反弹 shell、持久化、横向移动、凭据批量导出。
- S3 参数上限：命令只允许只读命令或显式声明命令，文件读取限定路径，上传限定临时目录与大小，数据提取限定行数与列数；上限写入审批记录并在执行前校验。

### 7.6 证据链

- 每条证据包含请求、响应、时间、工具版本、参数摘要、SHA-256。
- 相同内容只存一份 blob，多个验证/报告通过 refs 引用；删除以引用归零为条件。
- 报告快照保存证据 ID 与哈希；证据被报告引用时自动 pinned，报告删除后才进入清理候选。
- 下载接口需要管理员会话并记录审计；证据正文不进入普通日志。

---

## 8. 防护侧设计

### 8.1 数据面流水线

```
TLS 终止 / HTTP 解析
  → 连接数、头部、正文限额
  → 归一化（URL、Unicode、HTML 实体、multipart、JSON）
  → Coraza 事务（CRS + 自定义 + 虚拟补丁）
  → 速率与行为策略
  → 处置决策
  → 出站头重写
  → 上游转发
  → 可选响应检查（解压与体积上限）
  → 异步事件
```

支持策略：HTTP/1.1 与 HTTP/2；WebSocket 升级透传，但只做握手与帧头限额检查，不做正文深度规则；SSE 与流式响应不在默认响应检查范围，按站点开启且受字节上限约束。

### 8.2 规则引擎与快照语义

- Coraza v3 作为 SecLang 兼容内核，CRS v4 作为基线规则集。
- 控制面保存 SecLang 文本、CRS 版本与数据文件摘要；Coraza 无公开的编译产物序列化接口，因此所谓“快照”是“可重现的规则输入”，shield 加载时本地重编译。
- 规则实例按策略复用，不按站点复制；每个请求创建独立事务，WAF 实例并发安全。
- 热加载：构建新 WAF → 规则自检 → 原子替换 → 旧实例引用计数归零后延迟关闭；在途事务持有旧实例，禁止立即 `Close()`。
- 自检项：规则解析无错误、`SecRuleEngine=On`、CRS 规则条数不低于基线、金样本请求命中预期规则、金样本正常请求不误报。任一项失败回滚旧实例并告警。
- 规则编译在控制面完成解析与复杂度检查，编译诊断以结构化 errors 返回前端；shield 加载后再次自检。

### 8.3 处置模式

| 模式 | 行为 | 默认 |
| --- | --- | --- |
| observe | 记录命中，不阻断 | 新站点默认 |
| block | 超阈值阻断，返回 403 | 显式开启 |
| rate-limit | 超速返回 429 | 按策略 |

阻断阈值按入站/出站异常分数配置；Paranoia Level 与阈值在站点接入时设定，不全局写死。

### 8.4 协议防护与出站重写

- 以 Go `net/http` 解析器为准，设置 `MaxHeaderBytes`、连接上限、读头/读体/写超时与空闲超时；无法在 Go 解析器层表达的单头限制，通过前置限额与拒绝策略实现。
- `Content-Length` 与 `Transfer-Encoding` 冲突由 Go 解析器归一；出站请求重写为无歧义头部，避免把歧义传给上游。
- 慢速攻击：连接上限 + 读头超时 + 读体截止时间 + 每 IP 并发限制。
- 出站头重写：删除客户端 `X-Forwarded-For`、`X-Forwarded-Host`、`X-Forwarded-Proto`、`X-Original-URL`、`Forwarded`、`Host`，由 shield 重新生成；固定上游 Host 与 SNI，防止上游鉴权绕过。
- 真实 IP 只信任配置的 `trusted_proxies`；不在名单内的来源一律使用连接地址。
- 日志与事件对 Cookie、Authorization、Set-Cookie 脱敏。

### 8.5 TLS、域名与公网接入

- TLS 最低 1.2，优先 1.3；禁用弱套件与压缩。
- 静态证书与 ACME 两种模式；ACME 的 `HostPolicy` 只允许 `site_hostnames` 中已验证的域名；证书缓存目录权限 0700，私钥 0600。
  已实施：静态证书按 `shield_cert_dir/{域名}.crt` 与 `{域名}.key` 约定加载，非 Windows 平台拒绝组内/其他用户可读的私钥；ACME 仅对 `tls_mode=acme` 的已验证域名签发。
- 未知 Host/SNI 返回 421 或 404，禁止默认站点与按 IP 路由，防止串站与证书泄露。
  已实施：SNI 未命中路由时直接握手失败，无默认证书。
- HTTP 入口默认 301 到 HTTPS；ACME HTTP-01 例外路径放行。
- 域名接入前必须完成归属验证；未验证域名不进入 observe 或 block。
- 公网数据面启动条件：管理员已初始化、TLS 已配置、至少一个域名已验证；任一不满足直接退出，不降级为明文。
  已实施：非回环绑定还要求显式 `SHIELD_ALLOW_PUBLIC=true`；TLS 材料缺失或路由为空时进程直接退出。
- 管理口只监听回环，只接受 serve 的本地令牌；浏览器不直接访问 8084。

### 8.6 配置优先级与热更新

优先级从高到低：`shield` 进程环境变量 > 本地版本化快照 > PostgreSQL 配置 > 默认值。

- PostgreSQL 是站点、策略、规则的唯一事实源；控制面写入后递增版本。
- shield 正常运行时以 PG 版本为准；PG 不可用时使用最后快照继续服务，并在恢复后按版本号决定是否重载。
- 快照只包含非敏感配置与规则输入，权限 0600。
- 控制面到 shield 的通道使用每次启动生成的一次性 bearer token，写入 `data/shield/admin.token`（0600），serve 与 shield 共同读取；token 轮换不影响在途请求。
- token 只由 serve 生成；shield 启动时缺失或校验失败必须拒绝启动，不得自行生成或空放行。

### 8.7 故障模式

| 故障 | observe 站点 | block 站点 |
| --- | --- | --- |
| 规则引擎初始化失败 | fail-open，保持业务 | fail-closed，返回 503 |
| PG 不可用但快照存在 | 继续服务 | 继续服务 |
| 事件写入失败 | 不阻断，降级记录 | 不阻断，降级记录 |
| 上游不可达 | 502/504 | 502/504 |
| 事件队列满 | 丢弃采样通过事件，命中事件不丢 | 同左；丢弃期间站点置 degraded |

站点级 `fail_mode` 可覆盖默认行为，但必须显式开启并记录审计。事件队列满时不得丢弃 block/hit 事件，防止攻击者用高频请求冲掉自身攻击记录。

### 8.8 性能设计

- 规则集预编译，事务按请求创建，缓冲区复用，避免每请求分配。
- 请求体与响应体检查有字节上限；压缩响应先限制解压后大小与层数，防压缩炸弹。
- 事件异步批量写入，队列有界；命中事件优先，通过事件可采样。
- 基准门槛：4 vCPU / 8 GB 参考机，2k RPS 峰值、200 RPS 持续，P99 附加延迟 ≤ 5 ms，5xx 错误率 < 0.1%，常驻内存 ≤ 512 MB。指标为预算，P2 实测后回填；不达标优先降低规则复杂度与响应检查范围，不放宽限额。

---

## 9. 攻防闭环设计

### 9.1 提案生成与编译诊断

输入：finding 的 CWE、命中位置、payload 特征、站点策略。

输出：SecLang 规则草案、适用路径/参数、预期动作、测试样本、结构化编译诊断。

生成策略：

1. 优先复用 CRS 已有规则，只调整阈值或排除项。
2. CRS 未覆盖时生成虚拟补丁；虚拟补丁必须限定参数位置与模式，禁止过宽正则。
3. 提案必须通过 Coraza 解析与复杂度检查；诊断包含行号、错误码、修复建议与规则 diff。

已实施（P3-1）：

- 规则模板按 CWE 固定生成，不允许从 payload 自由拼接正则；CRS 覆盖类生成 `REQUEST_URI` 路径级阈值收紧，其余类生成 `ARGS:<参数>` 参数级虚拟补丁，参数名非法时回落 `ARGS` 并记录。
- 诊断逐条编译 SecLang，输出行号、错误码（`invalid_variable`/`invalid_action`/`invalid_regex`/`duplicate_rule_id`/`regex_too_long` 等）与修复建议；规则数上限 8 条、正则上限 512 字节、文本上限 8 KB。
- 编译失败保持 `draft`，不阻塞创建；重新编译失败会把 `compiled` 回退 `draft`，避免失败诊断进入部署。

### 9.2 回放验证

- 攻击样本：来自 finding 证据的原始请求与变异请求；S2/S3 样本默认不自动回放，需确认。
- 业务样本：从站点代理流量抽样并脱敏，本地保存，不进入仓库。
- 回放直接打到 shield 数据面，不直连上游。
- 最小样本量：每个漏洞类至少 100 条攻击样本、500 条业务样本；不足时结果为 `inconclusive`，不得晋级。
- 判定指标：攻击样本阻断率、业务样本误阻断率、延迟变化；默认晋级阈值攻击阻断率 ≥ 95%，业务误阻断率 ≤ 0.1%，连续两次回放通过。

已实施（P3-2）：

- 回放请求携带 `X-Skryx-Replay` 共享令牌，数据面只做 WAF 判定并返回 `403/204`，从不转发上游、不计站点限速、不写防护事件；令牌缺失或不匹配直接 400。
- 仿真判定：CRS 异常评分达到阻断阈值、实际中断、或命中闭环补丁（990100-990989）均记为命中；observe 状态补丁以 `pass` 注入，命中同样计入，用于预测阻断效果。
- 攻击样本优先读取样本库，缺失时由 finding 生成原始与变异请求；业务样本不足时自动从近 7 天通过事件补齐。S2/S3 高危样本标记 `requires_confirm`，默认跳过。
- 回放记录绑定提案版本；晋级要求当前版本最近连续两次 `passed`，任一失败或版本变化即失效。

### 9.3 覆盖率模型

- `防护覆盖率 = 已启用且回放通过的规则所覆盖的 Web 漏洞类数 / 知识库中 Web 相关漏洞类总数`
- `验证覆盖率 = 已实现验证器的漏洞类数 / 可验证漏洞类总数`
- `防护有效率 = 回放阻断的攻击样本数 / 回放攻击样本总数`
- `误报率 = 被阻断的业务样本数 / 业务样本总数`
- 覆盖率只统计有 CWE 映射、规则启用且回放验证通过的类，不用规则条数充数。

已实施（P3-3）：`GET /api/shield/loop/stats?days=30` 输出防护覆盖率、验证覆盖率、防护有效率与业务误报率；分母为内置规则模板覆盖的 8 个 Web 漏洞类，验证器覆盖 SQLi/XSS/SSRF/RCE 4 类；分 CWE 与站点明细由提案状态、回放结果与样本量聚合，统计窗口默认 30 天、上限 365 天。

---

## 10. 安全与合规

### 10.1 威胁模型

| 资产 | 威胁 | 控制 |
| --- | --- | --- |
| 管理员会话 | 暴力破解、会话劫持、CSRF | 标准密码哈希、失败锁定、HttpOnly + SameSite + Secure、Origin 校验、CSRF token、空闲超时 |
| 控制面 | 公网暴露、Host 绕过、XFP 伪造 | serve 强制回环；空 Host 拒绝；只信任配置代理的转发头 |
| 公网 WAF | HTTP 走私、头部注入、慢速攻击、规则绕过 | Go 解析器归一、限额、超时、归一化、绕过语料回归 |
| 利用能力 | 管理员账号失陷后被用于越权攻击 | 授权绑定、统一出站层、S2/S3 一次性确认、范围校验、出站限速、Kill Switch、审计 |
| 证据数据 | 凭据、Cookie、PII 泄露 | 最小采集、日志脱敏、文件权限、保留策略、受控下载、备份加密卷 |
| 数据库 | 凭据泄露、备份泄露 | 环境变量注入、最小权限账户、备份加密卷、可配置 `sslmode` |
| 供应链 | 依赖漏洞、GPL 污染 | 锁版、哈希校验、govulncheck、许可证审查、SQLMap 外置 |
| 配置漂移 | 管理口误暴露 | listener 分离、启动校验、审计、公网清单 |

### 10.2 认证与授权

- 单管理员模型保留；不实现多角色。
- 密码哈希沿用现行标准实现并锁定参数；新增依赖前不更换算法。
- 会话绝对时长 12 小时、空闲时长 30 分钟；认证请求刷新 `last_seen_at`，刷新写操作节流；登录成功轮换会话 ID。
- 空 `Host` 请求一律 403；`X-Forwarded-Proto` 只在 `trusted_proxies` 命中时采信。
- 敏感操作（S2/S3、站点切换 block、Kill Switch、规则激活）要求重新认证或二次确认。
- 所有控制面写操作做 Origin/Host 校验与 CSRF 校验。

### 10.3 审计

- 审计事件包含操作者、动作、资源、授权、来源 IP、时间、结果。
- 哈希链单写者、`prev_hash` 唯一、创世锚点、归档锚点；`skryx audit verify` 支持全链与区间校验。
- 历史认证审计以 `legacy` 导入，不接入新链，避免制造虚假连续性。
- 审计日志与业务日志分离；清理只删除已归档且有锚点的区间。

### 10.4 公网暴露清单

上线前必须逐项确认：

- [ ] 管理员已初始化，密码强度达标
- [ ] serve 只监听回环，管理口 8084 只监听回环
- [ ] shield 数据面与管理口分离
- [ ] TLS 证书有效，私钥权限 0600
- [ ] 至少一个域名归属验证通过，未知 Host 返回 421/404
- [ ] 站点处于 observe 模式并完成业务回归
- [ ] 防火墙仅放行 80/443 与必要回调端口
- [ ] 事件采样、保留与磁盘配额已设置
- [ ] 备份路径在加密卷，恢复演练通过
- [ ] Kill Switch 可用
- [ ] 日志脱敏抽查通过
- [ ] `LICENSES/` 与 `NOTICE` 已随发布包分发

已由代码与 CI 覆盖的项：serve/管理口回环绑定、数据面与管理口分离、TLS 私钥权限校验、未知 Host 拒绝、Kill Switch、发布包许可证。其余项（管理员密码强度、证书签发、业务回归、防火墙、保留与配额、备份演练、日志抽查）必须在目标环境逐项确认并记录。

### 10.5 合规边界

- 仅允许对已授权资产执行攻击；授权记录是执行前置条件，不是免责声明。
- 防护只接入自己拥有或书面受托运营的站点。
- 不提供规避法律义务、隐藏来源、批量攻击第三方的能力。
- SQLMap 等 GPL 工具由用户独立安装，项目不随包分发。

---

## 11. 性能与容量

### 11.1 SLO

| 指标 | 目标 | 说明 |
| --- | --- | --- |
| 防护数据面可用性 | 99.5% / 月 | 单机无 HA；扣除计划内维护窗口 |
| 控制面可用性 | 99.5% / 月 | 单机 |
| 防护附加延迟 | P99 ≤ 5 ms @ 2k RPS 峰值 | 参考机、CRS 基线；P2 实测单请求附加 0.57-0.66 ms，4 vCPU 峰值压测待部署环境复核 |
| 控制面 API | P95 ≤ 200 ms | 常规负载 |
| 事件丢失率 | 命中/阻断事件 0；通过事件按采样率统计 | 队列满只丢采样通过事件，按 kind 计数 |
| RPO / RTO | ≤ 24 h / ≤ 2 h | 单机备份恢复 |

### 11.2 容量基线

- 参考机：4 vCPU / 8 GB / SSD。
- 流量口径：200 RPS 持续、2k RPS 峰值；2k 不作为持续容量承诺。
- 事件策略：命中/阻断全量，通过事件默认 1% 采样。
- 容量测算：200 RPS × 86,400 s × 14 天 ≈ 2.42 亿请求；1% 采样约 242 万通过事件；按命中率 1% 估算另约 242 万命中事件，合计约 484 万行，按每行含索引约 3 KB 估算约 14.5 GB。命中率 10% 时约 2,662 万行、约 80 GB，必须缩短保留期或降低通过采样；命中事件不参与采样。
- 峰值测算：2k RPS 按每天 15 分钟估算为 180 万请求/天，14 天约 2,520 万请求；按 1% 命中率约 25 万命中事件，不构成容量主项。
- 分区：14 天 × 24 = 336 个小时分区，BRIN + 局部索引；分区数与磁盘配额纳入监控，超阈值先降通过采样，再缩短保留期，禁止关闭命中事件。
- 若持续流量超过 500 RPS，必须降低采样率或缩短保留期；不得以关闭命中事件换容量。
- 证据：按任务配额与全局配额双限制，超配额显式失败。
- 连接池：控制面、认证、shield 三池独立，按 PG `max_connections` 计算上限，设置 `MaxConns`、`MaxConnLifetime`、`statement_timeout`。

### 11.3 基准与压测

- 数据面：自研 Go 压测客户端，固定请求分布，测 P50/P95/P99、吞吐、分配、GC。
- 规则集对比：空规则、CRS PL1、CRS PL1 + 虚拟补丁三组。
- 控制面：现有 `scripts/load-test.ps1` 扩展关键接口。
- 每次发版保留基准结果，回归超过 20% 视为阻断。
- 已实施：`go test ./internal/shield -bench . -benchtime 2s`，基准用例覆盖直通、CRS PL1 观察/阻断、并发观察与 SNI 证书选择。

2026-12-15 基准实测（本机 Windows，20 逻辑核；数值含 httptest 请求构造与响应记录开销）：

| 场景 | 结果 | 分配 |
| --- | --- | --- |
| 直通（无 WAF） | 69.3 µs/op | 134 allocs/op |
| CRS PL1 观察（单并发） | 655.6 µs/op | 2983 allocs/op |
| CRS PL1 阻断（SQLi，不触达上游） | 565.0 µs/op | 2788 allocs/op |
| CRS PL1 观察（并发） | 82.9 µs/op，约 12k RPS | 2978 allocs/op |
| 静态证书 SNI 选择（缓存命中） | 10.6 µs/op | 8 allocs/op |

单请求 WAF 附加延迟约 0.57-0.66 ms，满足 P99 ≤ 5 ms 预算；并发吞吐在 20 逻辑核上约 12k RPS。4 vCPU 参考机的峰值压测在部署环境复核后回填，持续 200 RPS 口径无压力。基线以本表为准，回归超过 20% 阻断发版。

---

## 12. 可靠性与运维

### 12.1 启动与关闭

- `serve`：配置校验 → 迁移版本校验 → 认证初始化检查 → 队列 → HTTP/控制台 → 被动代理 → 出站代理。
- `shield`：配置校验 → 管理员初始化检查 → TLS 材料与公网前置校验 → 快照加载 → 规则编译自检 → 管理口 → 数据面。
- 关闭：停止接收新连接 → 排空在途请求（30 s）→ 刷新事件 → 关闭连接池。
- 非回环绑定前必须完成管理员初始化；serve 的非回环绑定直接视为配置错误并退出。

### 12.2 迁移与升级

- 迁移只由 `skryx migrate` 执行；serve/shield 只校验版本并拒绝在落后版本上启动。
- 升级顺序：停止服务 → 备份（含证据）→ 替换二进制 → 执行迁移 → 启动 → 健康检查 → 冒烟。
- 回滚：停止服务 → 恢复二进制与数据库/证据备份 → 启动；不允许在未备份的情况下执行迁移。

### 12.3 服务托管

- Windows：`golang.org/x/sys/windows/svc` 注册 `skryx serve` 与 `skryx shield` 为服务，`skx.ps1 service install|uninstall|status` 管理。
- Linux：提供 systemd unit 模板，`skx.ps1` 生成并安装。
- 现有 `skx.ps1 guard` 守护子命令改名 `watch`，避免与新 `shield` 进程混淆；PID 文件与日志标签同步更新。
- P0 同步改造 `scripts/skx.ps1`：构建 `cmd/skryx`、ldflags 版本路径、serve/shield 日志与 PID 标签、80/443 绑定权限检查、非回环监听检测、`restore` 子命令。
- 不引入 NSSM、PM2 等外部托管工具。

### 12.4 备份与恢复

- `skx.ps1 backup`：同一快照点执行 `pg_dump -Fc`、证据目录打包、配置快照摘要、全量 SHA-256 清单。
- `skx.ps1 restore`：校验清单与哈希，停止服务后恢复数据库、证据目录与配置快照。
- 恢复演练：空库恢复、迁移校验、抽样证据哈希校验、报告证据引用可打开。
- 备份必须存加密卷；脚本不内置自创加密格式。
- 密钥清单纳入备份：数据库口令、MITM CA 私钥、shield TLS 私钥、管理令牌；备份介质必须加密。

---

## 13. 可观测性

### 13.1 指标

| 指标 | 类型 | 用途 |
| --- | --- | --- |
| `skryx_shield_requests_total{site,mode,action}` | counter | 流量与处置 |
| `skryx_shield_request_duration_seconds` | histogram | 延迟 |
| `skryx_shield_rule_hits_total{rule_id,severity}` | counter | 规则命中 |
| `skryx_shield_event_queue_depth` | gauge | 背压 |
| `skryx_shield_events_dropped_total{kind}` | counter | 丢失，按 kind 区分 |
| `skryx_shield_degraded` | gauge | 降级状态 |
| `skryx_shield_upstream_errors_total{site}` | counter | 上游健康 |
| `skryx_offense_jobs_active` | gauge | 任务并发 |
| `skryx_offense_findings_total{class,severity}` | counter | 发现趋势 |
| `skryx_egress_denied_total{reason}` | counter | 出站拒绝 |
| `skryx_oast_interactions_total{protocol}` | counter | 回调健康 |
| `skryx_db_pool_*` | gauge | 连接池 |

指标只在回环暴露：serve `/metrics`，shield 管理口 `/metrics`。
已实施：shield 管理口 `/metrics` 按上表输出请求/处置、状态码、延迟直方图、规则命中、上游错误、TLS 握手结果与路由/队列/丢弃/降级；指标同样要求本地管理令牌，浏览器不直接访问 8084。serve `/metrics`（P4）输出控制面 HTTP 指标与运行任务、发现、证据占用、OAST 回调、队列积压、连接池与告警状态，仅在回环暴露；控制台「系统设置」展示同一份快照与告警列表。

### 13.2 日志与告警

- JSON 结构化，字段：时间、级别、组件、请求 ID、站点/任务、动作、耗时、错误码。
- 禁止记录完整请求体、响应体、Cookie、Authorization、数据库口令、证书私钥。
- 审计日志独立存储，不参与普通日志轮转删除。
- 告警：数据面降级、事件丢弃、上游错误率、规则自检失败、队列积压、磁盘配额、备份失败；配置 dead-man 检查，避免告警通道自身静默。

### 13.3 追踪

- 以请求 ID 串联控制面、任务、证据；P1-P3 不引入 OpenTelemetry 运行时依赖。
- P4 评估 OTLP 可选导出，默认关闭；引入前单独评审依赖体积与收益。

---

## 14. 测试与质量门禁

### 14.1 测试分层

| 层级 | 范围 | 工具 |
| --- | --- | --- |
| 单元 | 领域规则、归一化、规则编译、范围匹配、审批状态机 | `go test` |
| 集成 | PostgreSQL 存储、迁移、River 任务、HTTP 接口 | `go test` + 独立测试库 |
| 契约 | OpenAPI 响应结构、生成类型编译 | 契约测试 + `tsc` |
| 端到端 | 关键用户流程 | Playwright 无头模式 |
| 安全 | 认证、CSRF、路径遍历、请求走私、规则绕过、出站越权 | 专项用例 + `govulncheck` |
| 性能 | 数据面延迟/吞吐、控制面 P95 | Go benchmark + 压测脚本 |
| 规则回归 | 业务样本误阻断、攻击样本拦截 | 规则语料库 |

集成测试不使用容器：通过 `SKX_TEST_PG_DSN` 指向专用测试库，每次运行创建随机 schema，结束后清理；未配置时跳过并显式标注未验证。变量名统一为 `SKX_TEST_PG_DSN`，P0 同步修改现有脚本与实现中不一致的 `SKX_TEST_PG_ADMIN_DSN`；测试在既有测试库内创建随机 schema，不新建 database。测试库管理、Linux 路径与 Windows 路径必须同时可用。

### 14.2 门禁

| 门禁 | 阈值 |
| --- | --- |
| 格式化与静态检查 | `gofmt`、`go vet`、`staticcheck` 全绿 |
| 单元测试 | 核心域（offense/shield/shared/egress）覆盖率 ≥ 80%，总覆盖率 ≥ 70% |
| 竞态 | `go test -race` 全绿 |
| 迁移 | 空库与存量库 up/down 通过；认证基线迁移与旧库演练通过 |
| 契约 | OpenAPI 校验通过，生成类型可编译 |
| 前端 | `eslint`、`tsc --noEmit`、`vitest`、`vite build` 全绿 |
| 包体 | 首屏 JS gzip ≤ 400 KB（以基线实测后锁定）；ECharts 按需加载 |
| 无障碍 | `@axe-core` 无 serious/critical |
| 端到端 | P1 起关键流程 Playwright 通过 |
| 依赖安全 | `govulncheck` 无已知高危 |
| 数据面性能 | 达到第 11 章门槛 |
| 规则回归 | 攻击阻断率与误阻断率达到阈值；最小样本量满足第 9 章 |
| 构建 | 可复现构建，产物哈希清单 |

### 14.3 发布标准

- 版本号单一来源，发布文件名不含版本号。
- 构建使用 `-trimpath -buildvcs=false`，记录源码与依赖摘要。
- 发布包包含二进制、迁移文件、默认配置模板、部署说明、`LICENSES/`、`NOTICE`、SHA-256 清单。
- 升级前备份，升级后健康检查与冒烟测试通过。

---

## 15. 交付阶段与验收

### P0 地基与边界

交付：

- 迁移自举：认证表纳入版本化迁移，移除运行时 DDL 与自动迁移；删除认证审计自动清理循环；`skryx migrate` 单入口。
- 资产、授权、审批、审计链领域模型与 API；审计校验命令随 P0 交付。
- 统一出站层：出站代理、任务 token、外置工具代理注入、私网/元数据策略。
- 传输层授权校验、Kill Switch、S2/S3 一次性确认状态机；删除 SQLMap 全局危险开关。
- serve 强制回环、空 Host 拒绝、可信代理转发头校验、会话空闲超时。
- 进程骨架：`skryx serve` / `skryx shield` / `skryx migrate` / `skryx audit`。
- 任务创建与 River 入队同事务；Finding 旧状态值迁移。
- 控制台 `go:embed` 内嵌、SPA fallback 与缓存头、OpenAPI 契约、错误结构改造、分页二分改造、路由映射与重定向。
- 现有页面调用点同步迁移：`ProxyPanel`、`TaskList`、`Reports` 的分页与错误处理。
- `scripts/skx.ps1` 同步改造：构建 `cmd/skryx`、ldflags 版本路径、serve/shield 日志与 PID 标签、`guard`→`watch`、80/443 绑定权限检查、非回环监听检测、`restore` 子命令。
- CI 扩展：race、覆盖率、迁移、staticcheck、契约、前端包体。

验收：

- 未授权目标创建任务 100% 被拒。
- 外置工具经代理访问非授权域名、私网地址、越界重定向 100% 被拒。
- 授权过期、吊销、停止任务、token 过期后利用请求 100% 被拒。
- 审计链可重算、不可静默删除，`skryx audit verify` 在 P0 可用。
- 存量数据迁移前后行数与关键字段一致；旧库演练通过。
- 现有扫描、代理、报告功能回归通过；任务创建事务崩溃恢复用例通过。
- 生产环境不再依赖 `vite preview`；控制台由 serve 提供。
- `skx.ps1` 可完成 serve/shield 启停、状态、日志、备份与恢复；80/443 绑定权限检查生效。

### P1 进攻侧真实化

交付：

- 验证器框架与内置验证器。
- OAST 服务与回调关联，DNS 行为加固。
- 证据 blob/refs、引用计数、pinned、受控下载。
- 会话与多步流程、请求重放工作台。
- SQLMap 外部适配器与原生受控利用模块；高危选项只走一次性审批。
- 利用审批、限速、硬阻断、审计。
- 前端资产/授权/进攻域迁移，SSE 实时更新，列表筛选与统计。

验收：

- 对 SecurityLab 靶场完成 SQLi/XSS/RCE/SSRF/文件读取/上传验证。
- 每条 finding 有可复现证据与哈希，报告可打开证据。
- S2/S3 未确认执行 100% 被拒；重复 nonce 只执行一次。
- 危险 payload 与越界重定向被拦截。
- 外置工具代理注入的端到端测试通过。

### P2 防护数据面

交付：

- shield 进程、反向代理、站点接入、TLS/ACME、域名归属验证、未知 Host 策略。
- Coraza + CRS 集成、规则版本、热加载、实例引用计数、自检与回滚。
- 观测/阻断模式、事件采样与分区、限流、响应检查、出站头重写。
- 指标、基准、故障模式、Kill Switch、本地管理令牌。

验收：

- observe 模式业务样本零阻断。
- 阻断模式 OWASP Top 10 攻击样本拦截率达到阈值。
- 规则自检失败自动回滚；引擎被关闭或规则条数异常时拒绝加载。
- P99 附加延迟与内存达到门槛。
- 公网暴露清单逐项通过。

### P3 攻防闭环

交付：

- 规则提案、编译诊断、观测部署、回放、晋级/回滚。
- 覆盖率、有效率、误报率报表。
- 防护有效性回归。
- 前端闭环域。

验收：

- 一条真实漏洞从发现到阻断生效端到端可复现。
- 回放样本量满足第 9 章，指标达到阈值。
- 规则回滚后站点行为恢复。

### P4 生产化收尾

交付：

- Windows 服务 / systemd 托管、备份恢复、升级回滚。
- 指标面板、告警规则、dead-man 检查、审计归档。
- 端到端测试、发布包、许可证清单。
- WAF 自身绕过测试集与规则回归语料。
- 评估 `scanner` 表级重命名与 martian 替换，不默认执行。

验收：

- 备份恢复演练通过，证据哈希校验通过。
- 可复现构建与哈希校验通过。
- 全量 CI、性能、安全门禁全绿。
- 文档与部署清单完整。

### P4 实施状态

| 验收项 | 状态 |
| --- | --- |
| Windows 服务 / systemd 托管 | 已完成（P4-1） |
| 备份恢复与升级回滚 | 脚本与文档已完成；真实环境恢复演练待执行 |
| 指标面板、告警、dead-man、审计归档 | 已完成（P4-2） |
| 发布包、许可证、WAF 绕过语料、依赖漏洞扫描 | 已完成（P4-3），govulncheck 无漏洞 |
| API 级闭环端到端 | 已完成（P4-4）；登录→提案→样本→部署→两次回放→晋级→覆盖率统计，使用临时库与本地仿真数据面 |
| 全量 CI 与安全门禁 | 全绿；可复现构建哈希与备份恢复演练需在目标环境记录 |

尚未由本仓库验证、必须在部署环境执行的事项：真实漏洞从发现到阻断生效的端到端复现、4 vCPU 参考机峰值压测、公网暴露清单逐项确认、备份恢复演练与证据哈希抽查。

---

## 16. 风险登记册

| 风险 | 影响 | 概率 | 应对 |
| --- | --- | --- | --- |
| 单机 shield 成为单点 | 站点不可用 | 高 | 服务自愈、按模式 fail-open/closed、快照冷启动、明确 SLO |
| 外置工具绕过代理 | 越权攻击 | 中 | 强制注入代理参数与环境、版本白名单、代理侧校验、端到端拒绝测试 |
| 完整利用链被误用 | 法律与业务风险 | 中 | 授权域、一次性确认、Kill Switch、审计、硬阻断、单管理员残余风险声明 |
| CRS 误报导致业务中断 | 业务损失 | 中 | observe 先行、业务样本回放、站点级排除、灰度 |
| 规则绕过 | 防护失效 | 中 | 归一化、绕过语料、独立评审、回放验证 |
| 事件洪泛冲掉攻击记录 | 审计失效 | 中 | 命中事件不丢、通过事件采样、degraded 告警、队列背压 |
| 事件表膨胀 | 数据库压力 | 中 | 小时分区、BRIN、采样、14 天保留、容量监控 |
| 证据含敏感数据 | 泄露 | 中 | 最小采集、脱敏、权限、保留、受控下载、备份加密 |
| Coraza 实例泄漏 | 内存增长 | 中 | 按策略复用、引用计数、延迟关闭、内存基准 |
| 迁移破坏认证数据 | 管理面不可用 | 中 | 不重命名 schema、认证基线迁移、旧库演练、备份回滚 |
| SQLMap GPL 污染 | 许可证风险 | 高 | 外置安装、不随包分发、适配器隔离、历史源码清理 |
| 依赖维护不活跃 | 安全与兼容风险 | 中 | 锁版、govulncheck、替换预案（martian） |
| 公网配置错误 | 管理口泄露 | 低 | serve 强制回环、listener 分离、启动校验、清单复核 |
| 扫描任务耗尽资源 | 数据面抖动 | 中 | 进程隔离、独立连接池、并发与速率上限 |

---

## 17. 专家评审记录

### 17.1 第一轮独立评审

| 角色 | 结论 | P0 数量 | 关键问题 |
| --- | --- | --- | --- |
| 首席架构师 + 红队 | 有条件通过 | 7 | 外置工具绕过授权、私网策略缺失、schema 重命名自举冲突、历史 finding 授权矛盾、全局 SQLMap 开关、审计校验时序、管理台公网暴露 |
| WAF + 安全合规 | 有条件通过 | 5 | serve 公网路径不存在且无 TLS、Coraza 快照不可序列化与实例生命周期、事件丢弃可被洪泛利用、未知 Host/SNI、空 Host 与 XFP 信任缺陷 |
| 数据 + SRE | 有条件通过 | 5 | schema 重命名破坏认证与审计、证据唯一键无法多引用、备份不含证据正文、容量测算差 1000 倍、审计链无强制串行与锚点 |
| 前端 + 交付 | 不通过 | 6 | 缺信息架构、游标分页与 AntD Table 冲突、错误结构无迁移、OpenAPI 时序倒置、控制台托管形态未定义、前端门禁不可执行 |

### 17.2 修订裁决

| 评审问题 | 裁决 | 落点 |
| --- | --- | --- |
| 外置工具绕过授权 | 接受，新增统一出站层与代理注入 | 7.2 |
| 私网/元数据策略 | 接受，授权增加 `allowed_cidrs`，默认拒绝 | 7.2 |
| schema 重命名 | 不接受，保留 `scanner`，P4 再评估表级重命名 | 5.1 |
| 历史 finding 授权 | 接受，历史数据 `authz_id=NULL`、`source=legacy`，不伪造授权 | 5.3 |
| 全局 SQLMap 危险开关 | 接受，删除，改为一次性审批放行 | 7.5 |
| 审计校验时序 | 接受，`skryx audit verify` 提前到 P0 | 15 |
| 管理台公网暴露 | 接受，serve 永不监听非回环 | 3.2、10.2 |
| Coraza 快照语义 | 接受，快照为 SecLang + CRS 版本，shield 本地重编译 | 8.2 |
| Coraza 实例生命周期 | 接受，按策略复用、引用计数、延迟关闭、自检 | 8.2 |
| 事件丢弃 | 接受，命中事件不丢，通过事件采样 | 8.7、11.2 |
| 未知 Host/SNI | 接受，421/404，禁止默认站点 | 8.5 |
| 空 Host 与 XFP | 接受，空 Host 403，XFP 只信可信代理 | 10.2 |
| 证据多引用 | 接受，拆 blob/refs 与引用计数 | 5.3 |
| 备份不含证据 | 接受，备份包含证据正文与清单 | 12.4 |
| 容量测算 | 接受，改为 200 RPS 持续、2k 峰值、采样与 14 天保留 | 11.2 |
| 审计链串行与锚点 | 接受，advisory lock、prev_hash 唯一、锚点归档 | 5.3、10.3 |
| 信息架构 | 接受，新增六域路由映射 | 6.4 |
| 游标分页冲突 | 接受，高频列表游标，管理列表 page + total | 6.1 |
| 错误结构迁移 | 接受，P0 同步改造前端 | 6.1 |
| OpenAPI 时序 | 接受，提前到 P0 | 6.1、15 |
| 控制台托管 | 接受，`go:embed` 内嵌 serve，生产不用 `vite preview` | 3.2 |
| 前端门禁 | 接受，包体、无障碍、E2E 入门禁 | 14.2 |
| SQLMap GPL | 接受，外置安装，不随包分发 | 4.3 |
| 许可证 NOTICE | 接受，发布包包含 LICENSES/NOTICE | 4.3、10.4 |

### 17.3 遗留待验证项

以下项目无法在文档阶段证实，必须在对应阶段实测并回填：

- Coraza v3 与 CRS v4 的具体兼容矩阵、规则条数基线与内存占用。
- 2k RPS 峰值下 P99 ≤ 5 ms 的可达性。
- 事件采样率、分区与 14 天保留在目标机器上的实际库容与写入吞吐。
- 统一出站代理对 katana、nuclei、sqlmap 的代理支持与版本兼容。
- 现有动态库到版本化迁移的旧库演练结果。
- 现有认证实现的空闲超时、Host 校验与可信代理改造回归。

### 17.4 第二轮复核

| 角色 | 第二轮结论 | 未闭合项 | 处理 |
| --- | --- | --- | --- |
| 首席架构师 + 红队 | 仍有阻断 | 代理端点契约不完整；WebSocket 表述矛盾 | 已补 `POST /proxy/flows/{id}/scan`、`DELETE /proxy/flows`；已限定控制面不引入 WebSocket、数据面升级透传 |
| WAF + 安全合规 | 仍有阻断 | 容量算术错误；令牌启动顺序；旧审计清理冲突 | 已重算容量；shield 缺令牌拒绝启动；删除旧审计自动清理 |
| 数据 + SRE | 通过 | 4 项非阻断：容量、测试变量名、Finding 状态映射、River 事务 | 已全部修订 |
| 前端 + 交付 | 仍有阻断 | 容量、分页调用点顺序、`skx.ps1` P0 改造 | 已全部修订 |

最终裁决：P0 阻断项全部闭合，方案可批准进入 P0 编码；17.3 实测项作为阶段门禁，不得以文档结论替代实测。

---

## 18. 待批准事项

| 事项 | 默认建议 | 影响 |
| --- | --- | --- |
| 新增依赖审批 | 批准第 4.3 节运行时依赖 | 不批准则 P1/P2 无法按方案实施 |
| SQLMap 外置 | 采用外置安装与适配器 | 影响完整利用链交付方式与许可证边界 |
| 公网接入方式 | 静态证书优先，ACME 可选 | 影响站点接入流程与端口要求 |
| 证据保留期 | 365 天，报告引用期间 pinned | 影响磁盘容量与隐私风险 |
| 事件保留与采样 | 14 天，命中全量，通过 1% | 影响容量与取证完整性 |
| 闭环晋级阈值 | 攻击阻断 ≥ 95%，误阻断 ≤ 0.1%，最小样本 100/500 | 影响规则上线速度与业务风险 |
| 服务托管方式 | Windows 服务 + systemd | 影响部署脚本与运维流程 |
| 响应检查 | P3 默认关闭，按站点开启 | 影响防护深度与延迟 |
| 远程管理方式 | 仅 SSH 隧道/VPN，不提供公网管理台 | 影响远程运维便利性 |
