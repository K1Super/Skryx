# 第三方组件与许可证

Skryx 发布包包含以下第三方软件。项目自身许可由发布方确定，本文件只记录第三方组件与许可证，供合规审查与再分发使用。

## Go 运行时依赖

| 组件 | 版本 | 许可证 | 用途 |
| --- | --- | --- | --- |
| github.com/corazawaf/coraza/v3 | 3.8.1 | Apache-2.0 | WAF 规则引擎 |
| github.com/corazawaf/coraza-coreruleset/v4 | 4.25.0 | Apache-2.0 | OWASP CRS 规则集 |
| github.com/go-chi/chi/v5 | 5.5.0 | MIT | HTTP 路由 |
| github.com/golang-migrate/migrate/v4 | 4.20.1 | MIT | 数据库迁移 |
| github.com/google/martian/v3 | 3.3.3 | Apache-2.0 | 被动代理（存量） |
| github.com/google/uuid | 1.6.0 | BSD-3-Clause | UUID |
| github.com/hashicorp/go-retryablehttp | 0.7.8 | MPL-2.0 | 带重试的 HTTP 客户端 |
| github.com/jackc/pgx/v5 | 5.13.0 | MIT | PostgreSQL 驱动 |
| github.com/knadh/koanf/v2 及 parsers/providers | 2.4.1 / 1.1.1 / 1.2.1 | MIT | 配置加载 |
| github.com/riverqueue/river | 0.51.2 | MPL-2.0 | 任务队列 |
| go.uber.org/zap | 1.26.0 | MIT | 结构化日志 |
| golang.org/x/crypto | 0.59.0 | BSD-3-Clause | ACME、密码哈希 |
| golang.org/x/sys | 0.50.0 | BSD-3-Clause | Windows 服务与系统调用 |
| golang.org/x/time | 0.16.0 | BSD-3-Clause | 速率限制 |
| gopkg.in/yaml.v3 | 3.0.1 | MIT / Apache-2.0 | YAML 解析 |

传递依赖（含 golang.org/x/net、golang.org/x/text、google.golang.org/protobuf、jackc/pgpassfile、pgservicefile、puddle、miekg/dns、fsnotify、tidwall/gjson、valyala 等）的许可证以各自模块 LICENSE 为准，完整清单见发布源码的 `scanner-engine/go.sum`。

## 内嵌前端依赖

| 组件 | 许可证 | 用途 |
| --- | --- | --- |
| react / react-dom | MIT | UI 运行时 |
| react-router-dom | MIT | 前端路由 |
| antd / @ant-design/icons | MIT | 组件库 |
| @tanstack/react-query | MIT | 服务端状态 |
| axios | MIT | HTTP 客户端 |
| vite | MIT | 构建工具（不随产物分发源码） |
| typescript | Apache-2.0 | 类型检查（构建期） |

## 规则与数据

- OWASP Core Rule Set v4（Apache-2.0）以内嵌资源形式随二进制分发。
- 扫描模板来自项目内置的 nuclei-templates 快照，许可为 MIT；模板源文件见 `scanner-engine/templates/`。

## 不随包分发的组件

- SQLMap 由用户独立安装，项目不随包分发（GPLv2）。
- PostgreSQL 为系统服务，需要用户自行安装。
