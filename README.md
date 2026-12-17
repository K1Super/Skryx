<h1 align="center">Skryx</h1>

<p align="center">面向个人安全研究的顶级 Web 漏洞扫描平台</p>

<p align="center">
  <a href="https://github.com/K1Super/Skryx">github.com/K1Super/Skryx</a>
</p>

## 概述

Skryx 是一套个人自用的 Web 漏洞扫描平台，覆盖资产发现、模板化漏洞检测、被动流量分析、漏洞验证与报告输出。平台以本地原生进程方式运行，不依赖容器编排，适合个人授权测试、内网实验与安全研究。

## 核心能力

- 资产与授权：维护授权资产、路径/端口范围与有效期，扫描任务必须绑定 active 授权
- 主动扫描：URL 发现、模板化漏洞检测、任务队列与结果持久化
- 出站治理：katana、nuclei 等外置工具强制经任务级出站代理，越界目标与私网地址默认拒绝
- 模板中心：检索官方 Nuclei 模板库与自定义模板，按来源、类型、严重级别、标签筛选
- 被动代理：记录浏览器流量，查看请求与响应详情，一键投递扫描
- 报告中心：任务与漏洞快照持久化，历史列表、在线预览、HTML 与 PDF 下载
- SQLMap 控制台：注入检测、数据库枚举与接管，扫描引擎自动管理子进程

## 架构

```
浏览器 / 管理后台
        │
        ▼
  Skryx 扫描引擎
API · 任务队列 · 模板检测 · 被动代理
        │
        ▼
    PostgreSQL
任务 · 结果 · 代理流量 · 报告快照
```

- 扫描引擎：Go + chi + koanf + River + katana + nuclei + martian
- 管理后台：React 18 + TypeScript + Ant Design 5 + TanStack Query
- 数据库：PostgreSQL（任务、结果、代理流量、报告均持久化）

## 快速开始

### 环境要求

| 组件 | 版本 |
|------|------|
| Go | 1.26+ |
| Node.js | 18+ |
| PostgreSQL | 15+ |
| Python | 3.8+（SQLMap 子进程） |

PDF 报告使用本机 Edge/Chrome 渲染，也可通过 `SKX_PDF_RENDERER` 指定浏览器路径。

### 外部引擎

Skryx 调用官方 nuclei 与 katana 二进制执行漏洞检测与 URL 发现。请将对应平台的官方可执行文件放入 `scanner-engine/bin/`，或在 `.env.local` 中通过 `NUCLEI_PATH`、`KATANA_PATH` 指定路径。

### 配置

```bash
# Windows
copy .env.example .env.local

# Linux / macOS
cp .env.example .env.local
```

在 `.env.local` 中填写本机数据库口令 `PG_PASSWORD`。该文件已被 git 忽略，不会进入版本库。

### Windows

通过 PowerShell 7 运行统一入口：

```bat
scripts\skx.ps1 start
```

常用命令：

| 命令 | 说明 |
|------|------|
| `scripts\skx.ps1 check` | 检查依赖、配置与端口 |
| `scripts\skx.ps1 init-db` | 初始化 PostgreSQL 数据库 |
| `scripts\skx.ps1 start` | 执行迁移，启动控制面、扫描 worker、被动代理与内嵌控制台 |
| `scripts\skx.ps1 status` | 查看端口、健康状态与进程记录 |
| `scripts\skx.ps1 logs -Name scanner -Follow` | 实时查看日志 |
| `scripts\skx.ps1 stop` | 停止守护进程与应用服务 |
| `scripts\skx.ps1 build -Clean` | 构建前端、复制静态产物并编译单二进制 |
| `scripts\skx.ps1 start -Dev` | 开发模式：额外启动 Vite 开发服务器（4000） |

生产环境控制台由 `scanner.exe serve` 内嵌托管，不再依赖 `vite preview`。首次启动后先创建管理员，再在“资产与授权”页创建资产和授权，之后才能创建扫描任务。

### Linux

统一 CLI 需要 PowerShell 7，所有命令与 Windows 一致：

```bash
pwsh -File scripts/skx.ps1 start
pwsh -File scripts/skx.ps1 check
pwsh -File scripts/skx.ps1 status
pwsh -File scripts/skx.ps1 stop
```

### 访问地址

| 服务 | 地址 |
|------|------|
| 管理后台与控制面 | http://localhost:8082 |
| 扫描引擎 API | http://127.0.0.1:8082 |
| 被动代理 | http://127.0.0.1:8083 |
| 出站代理（内部） | http://127.0.0.1:8085 |
| PostgreSQL | localhost:5432 |

控制面、被动代理与出站代理默认仅监听本机。远程管理请使用 SSH 隧道或 VPN，不提供公网管理台。开发模式下 Vite 控制台仍为 http://localhost:4000。

## 被动代理与 HTTPS

1. 将浏览器或系统代理指向 `127.0.0.1:8083`
2. HTTP 流量会被自动记录
3. 需要记录 HTTPS 时，生成并信任本地 CA：

```powershell
cd scanner-engine
.\scanner.exe -generate-ca
```

重启扫描引擎后，在管理后台「被动代理」页面下载 CA 证书，并安装到浏览器或系统信任根。未启用 MITM 时，HTTPS 仅记录 CONNECT 隧道条目。

## 报告中心

选择扫描任务后生成报告，平台会保存任务与漏洞快照：

- 历史报告列表与按任务筛选
- 在线预览漏洞明细与证据
- 下载自包含 HTML 报告
- 下载 PDF 报告（使用本机 Edge/Chrome 渲染，可通过 `SKX_PDF_RENDERER` 指定）

报告默认保留最近 200 份，可通过 `.env.local` 的 `REPORT_RETENTION` 调整。

## 模板库

官方模板位于 `scanner-engine/templates/nuclei-templates-10.5.4`。更新时替换为新版本目录并重启扫描引擎，模板索引会根据文件指纹自动重建。运行时通过 `-duc` 禁用自动更新，避免任务执行期间版本漂移。

自定义模板放入 `scanner-engine/templates/custom`，支持 Nuclei YAML 格式，可用于模板中心筛选与指定模板扫描。

## 工程化检查

```powershell
.\scripts\ci.ps1             # gofmt / go vet / go test / 前端构建
.\scripts\smoke-test.ps1     # 运行中服务的 API 冒烟检查
.\scripts\load-test.ps1      # 接口性能压测
```

## 安全说明

- 本项目仅用于已授权的安全测试与漏洞验证
- 请勿对未授权目标执行扫描或攻击
- 被动代理会记录请求头与正文，请在受控环境中使用
- 数据库口令、CA 私钥等敏感文件已被 git 忽略，请妥善保管

## 文档

- [本地原生部署指南](docs/deployment.md)
- [Web 注入攻击方式](docs/knowledge/web-injection.md)
- [网络层与链路层攻击方式](docs/knowledge/network-attack.md)

## 目录结构

```
Skryx/
├── scanner-engine/        Go 控制面、扫描 worker、出站代理与内嵌控制台
│   ├── cmd/skryx/         单二进制命令入口（serve / shield / migrate / audit / version）
│   └── internal/          offense / egress / shared / webui / server / store
├── dashboard/             React 管理后台
├── scripts/               CI、冒烟、性能与服务管理 CLI
│   └── skx.ps1            统一入口：检查 / 迁移 / 启停 / 构建 / 清理
├── docs/
│   ├── deployment.md      本地原生部署指南
│   ├── api/openapi.yaml   控制面接口契约
│   ├── design/            攻防一体平台生产方案
│   └── knowledge/         Web 注入与网络攻击方式
├── VERSION                单一版本源
└── .env.example           环境配置模板
```
