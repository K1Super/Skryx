/**
 * SQLMap 集成常量与中文映射
 *
 * 所有数据均与后端 scanner-engine/internal/sqlmap/metadata.go 一致
 */

import { palette } from '../../lib/design'

// ============================================================
// API 路径
// ============================================================

export const SQLMAP_API = {
  STATUS: '/sqlmap/status',
  QUICK_START: '/sqlmap/quick-start',
  TAMPERS: '/sqlmap/metadata/tampers',
  DBMS: '/sqlmap/metadata/dbms',
  TECHNIQUES: '/sqlmap/metadata/techniques',
  OPTIONS: '/sqlmap/metadata/options',
  // 反向代理：所有 sqlmapapi 原生端点都通过此前缀访问
  PROXY: '/sqlmap/proxy',
} as const

// ============================================================
// 选项数据类型
// ============================================================

export type OptionDataType = 'string' | 'boolean' | 'integer' | 'float'

export interface OptionSpec {
  name: string
  datatype: OptionDataType
  category?: string
}

export interface OptionGroup {
  name: string
  cn_name: string
  options: OptionSpec[]
}

// ============================================================
// Tamper 元数据
// ============================================================

export interface TamperInfo {
  name: string
  file: string
  priority: string
  description: string
  details: string
  example: string
  source: string
}

// 优先级排序权重（值越大越优先执行）
export const PRIORITY_WEIGHT: Record<string, number> = {
  HIGHEST: 100,
  HIGHER: 50,
  HIGH: 10,
  NORMAL: 0,
  LOW: -10,
  LOWER: -50,
  LOWEST: -100,
}

// 优先级文字色（中性 Tag 上的语义强调）
export const PRIORITY_COLOR: Record<string, string> = {
  HIGHEST: palette.red,
  HIGHER: palette.orange,
  HIGH: palette.amber,
  NORMAL: palette.accentText,
  LOW: palette.label2,
  LOWER: palette.label2,
  LOWEST: palette.label2,
}

// ============================================================
// DBMS 元数据
// ============================================================

export interface DbmsInfo {
  dir: string
  name: string
  has_fingerprint: boolean
  has_enumeration: boolean
  has_filesystem: boolean
  has_takeover: boolean
  has_connector: boolean
  has_syntax: boolean
}

// DBMS 类别分组（便于在 UI 中分类展示）
export const DBMS_CATEGORY: Record<string, { category: string }> = {
  mysql: { category: '关系型数据库' },
  mssqlserver: { category: '关系型数据库' },
  oracle: { category: '关系型数据库' },
  postgresql: { category: '关系型数据库' },
  sqlite: { category: '嵌入式数据库' },
  sybase: { category: '关系型数据库' },
  db2: { category: '关系型数据库' },
  informix: { category: '关系型数据库' },
  firebird: { category: '嵌入式数据库' },
  maxdb: { category: '关系型数据库' },
  hsqldb: { category: '嵌入式数据库' },
  h2: { category: '嵌入式数据库' },
  monetdb: { category: '列式数据库' },
  derby: { category: '嵌入式数据库' },
  vertica: { category: '列式数据库' },
  mckoi: { category: '嵌入式数据库' },
  presto: { category: '分布式查询引擎' },
  altibase: { category: '关系型数据库' },
  mimersql: { category: '关系型数据库' },
  clickhouse: { category: '列式数据库' },
  cratedb: { category: '分布式数据库' },
  cubrid: { category: '关系型数据库' },
  cache: { category: '关系型数据库' },
  extremedb: { category: '嵌入式数据库' },
  frontbase: { category: '关系型数据库' },
  hana: { category: '关系型数据库' },
  raima: { category: '嵌入式数据库' },
  snowflake: { category: '云数据仓库' },
  spanner: { category: '云数据库' },
  virtuoso: { category: '关系型数据库' },
  access: { category: '桌面数据库' },
}

// ============================================================
// Technique 元数据
// ============================================================

export interface TechniqueInfo {
  id: number
  code: string
  name: string
  cn_name: string
  payload_dir: string
  description: string
  example: string
  scenario: string
}

// ============================================================
// 特殊选项枚举
// ============================================================

// technique 选项的可选值（B/E/I/Q/S/U + 扩展）
export const TECHNIQUE_OPTIONS = [
  { label: 'B - 布尔盲注', value: 'B' },
  { label: 'E - 报错注入', value: 'E' },
  { label: 'I - 内联查询', value: 'I' },
  { label: 'Q - 内联子查询', value: 'Q' },
  { label: 'S - 堆叠查询', value: 'S' },
  { label: 'T - 时间盲注', value: 'T' },
  { label: 'U - UNION 查询', value: 'U' },
]

// os 选项
export const OS_OPTIONS = [
  { label: 'Linux', value: 'Linux' },
  { label: 'Windows', value: 'Windows' },
]

// method 选项
export const METHOD_OPTIONS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']

// authType 选项
export const AUTH_TYPE_OPTIONS = [
  { label: 'Basic', value: 'Basic' },
  { label: 'Digest', value: 'Digest' },
  { label: 'Bearer', value: 'Bearer' },
  { label: 'NTLM', value: 'NTLM' },
]

// risk/level 范围
export const RISK_OPTIONS = [
  { label: '1 - 默认（谨慎）', value: 1 },
  { label: '2 - 中等', value: 2 },
  { label: '3 - 激进（OR 操作）', value: 3 },
]

export const LEVEL_OPTIONS = [
  { label: '1 - 默认（GET/POST）', value: 1 },
  { label: '2 - Cookie/UA/Referer', value: 2 },
  { label: '3 - Host 头', value: 3 },
  { label: '4 - 全部（深度）', value: 4 },
  { label: '5 - 全部（含罕见）', value: 5 },
]

// dumpFormat 选项
export const DUMP_FORMAT_OPTIONS = [
  { label: 'CSV', value: 'CSV' },
  { label: 'HTML', value: 'HTML' },
  { label: 'SQLITE', value: 'SQLITE' },
]

// torType 选项
export const TOR_TYPE_OPTIONS = [
  { label: 'HTTP', value: 'HTTP' },
  { label: 'SOCKS4', value: 'SOCKS4' },
  { label: 'SOCKS5', value: 'SOCKS5' },
]

// regType 选项
export const REG_TYPE_OPTIONS = [
  { label: 'REG_SZ', value: 'REG_SZ' },
  { label: 'REG_DWORD', value: 'REG_DWORD' },
  { label: 'REG_BINARY', value: 'REG_BINARY' },
  { label: 'REG_EXPAND_SZ', value: 'REG_EXPAND_SZ' },
  { label: 'REG_MULTI_SZ', value: 'REG_MULTI_SZ' },
]

// verbose 范围
export const VERBOSE_OPTIONS = [
  { label: '0 - 仅致命错误', value: 0 },
  { label: '1 - 错误', value: 1 },
  { label: '2 - 警告', value: 2 },
  { label: '3 - 信息（默认）', value: 3 },
  { label: '4 - 调试', value: 4 },
  { label: '5 - 详细', value: 5 },
  { label: '6 - 极详细', value: 6 },
]

// ============================================================
// 特殊选项控件映射
// ============================================================

// 特殊控件类型：某些选项需要用 Select/Checkbox.Group 等特殊控件
export type SpecialControlType =
  | 'technique'
  | 'dbms'
  | 'os'
  | 'method'
  | 'authType'
  | 'risk'
  | 'level'
  | 'dumpFormat'
  | 'torType'
  | 'regType'
  | 'verbose'
  | 'tamper'
  | 'textarea'

// 选项名 → 特殊控件映射
export const SPECIAL_CONTROLS: Record<string, SpecialControlType> = {
  // Request
  method: 'method',
  authType: 'authType',
  torType: 'torType',
  data: 'textarea',
  cookie: 'textarea',
  headers: 'textarea',
  evalCode: 'textarea',

  // Injection
  dbms: 'dbms',
  os: 'os',
  tamper: 'tamper',
  prefix: 'textarea',
  suffix: 'textarea',

  // Detection
  risk: 'risk',
  level: 'level',
  regexp: 'textarea',

  // Techniques
  technique: 'technique',
  uCols: 'textarea',
  uValues: 'textarea',

  // Enumeration
  sqlQuery: 'textarea',
  dumpWhere: 'textarea',
  exclude: 'textarea',

  // General
  dumpFormat: 'dumpFormat',

  // Windows
  regType: 'regType',

  // Miscellaneous
  verbose: 'verbose',
}

// 选项中文描述
export const OPTION_LABELS: Record<string, string> = {
  // Target
  direct: '直接连接（DBMS URL，如 mysql://user:pass@host/db）',
  url: '目标 URL',
  logFile: '日志文件路径',
  bulkFile: '批量 URL 文件',
  requestFile: '请求文件路径',
  sessionFile: '会话文件恢复',
  googleDork: 'Google Dork',
  configFile: '配置文件',
  openApiFile: 'OpenAPI 文件',
  openApiBase: 'OpenAPI Base URL',
  openApiTags: 'OpenAPI 标签筛选',

  // Request
  method: 'HTTP 方法',
  data: 'POST 数据',
  paramDel: '参数分隔符',
  cookie: 'Cookie',
  cookieDel: 'Cookie 分隔符',
  liveCookies: '实时 Cookie URL',
  loadCookies: '加载 Cookie 文件',
  dropSetCookie: '忽略 Set-Cookie',
  http2: 'HTTP/2',
  agent: 'User-Agent',
  mobile: '使用手机 UA',
  randomAgent: '随机 UA',
  host: 'Host 头',
  referer: 'Referer 头',
  headers: '额外请求头',
  authType: '认证类型',
  authCred: '认证凭据（user:pass）',
  authFile: '认证 PEM 文件',
  abortCode: '中止状态码',
  ignoreCode: '忽略状态码',
  ignoreProxy: '忽略系统代理',
  ignoreRedirects: '忽略重定向',
  ignoreTimeouts: '忽略超时',
  proxy: '代理地址',
  proxyCred: '代理凭据',
  proxyFile: '代理列表文件',
  proxyFreq: '代理切换频率',
  tor: '使用 Tor',
  torPort: 'Tor 端口',
  torType: 'Tor 类型',
  checkTor: '检查 Tor 连通性',
  delay: '请求延时（秒）',
  timeout: '超时（秒）',
  retries: '重试次数',
  retryOn: '重试触发字符串',
  rParam: '随机化参数',
  safeUrl: '安全 URL',
  safePost: '安全 POST',
  safeReqFile: '安全请求文件',
  safeFreq: '安全请求频率',
  skipUrlEncode: '跳过 URL 编码',
  skipXmlEncode: '跳过 XML 编码',
  csrfToken: 'CSRF Token 参数',
  csrfUrl: 'CSRF Token 获取 URL',
  csrfMethod: 'CSRF 获取方法',
  csrfData: 'CSRF 获取数据',
  csrfRetries: 'CSRF 重试',
  forceSSL: '强制 SSL',
  chunked: '分块传输',
  hpp: 'HTTP 参数污染',
  evalCode: 'Python eval 代码',

  // Optimization
  optimize: '一键优化',
  keepAlive: 'Keep-Alive',
  noKeepAlive: '禁用 Keep-Alive',
  nullConnection: '空连接（仅看长度）',
  threads: '并发线程数',

  // Injection
  testParameter: '测试参数',
  skip: '跳过参数',
  skipStatic: '跳过静态参数',
  paramExclude: '排除参数',
  paramFilter: '参数过滤',
  dbms: '指定 DBMS',
  dbmsCred: 'DBMS 凭据',
  os: '后端 OS',
  invalidBignum: '大数伪装',
  invalidLogical: '逻辑伪装',
  invalidString: '字符串伪装',
  noCast: '禁用 CAST',
  noEscape: '禁用转义',
  prefix: '注入前缀',
  suffix: '注入后缀',
  tamper: 'Tamper 脚本',
  proof: '显示证明 payload',

  // Detection
  level: '检测级别',
  risk: '风险等级',
  string: '匹配字符串',
  notString: '排除字符串',
  regexp: '正则匹配',
  code: '匹配状态码',
  smart: '智能检测',
  textOnly: '仅文本对比',
  titles: '仅标题对比',

  // Techniques
  technique: '注入技术',
  nosql: 'NoSQL 注入',
  graphql: 'GraphQL 注入',
  ldap: 'LDAP 注入',
  xpath: 'XPath 注入',
  ssti: 'SSTI 模板注入',
  xxe: 'XXE 注入',
  hql: 'HQL 注入',
  oobServer: 'OOB 服务器',
  oobToken: 'OOB Token',
  timeSec: '延时秒数',
  timeless: '无时间盲测',
  uCols: 'UNION 列数',
  uChar: 'UNION 字符',
  uFrom: 'UNION FROM',
  uValues: 'UNION VALUES',
  dnsDomain: 'DNS 域名',
  secondUrl: '二阶 URL',
  secondReq: '二阶请求文件',

  // Fingerprint
  extensiveFp: '深度指纹',

  // Enumeration
  getAll: '获取全部',
  getBanner: '数据库 Banner',
  getCurrentUser: '当前用户',
  getCurrentDb: '当前数据库',
  getHostname: '主机名',
  isDba: 'DBA 检测',
  getUsers: '所有用户',
  getPasswordHashes: '密码哈希',
  getPrivileges: '权限',
  getRoles: '角色',
  getDbs: '所有数据库',
  getTables: '所有表',
  getColumns: '所有列',
  getSchema: 'Schema',
  getCount: '行数',
  dumpTable: 'Dump 表',
  dumpAll: 'Dump 全部',
  search: '搜索',
  getComments: '获取注释',
  getStatements: '获取语句',
  getProcs: '存储过程',
  db: '数据库',
  tbl: '表',
  col: '列',
  exclude: '排除',
  pivotColumn: '枢轴列',
  dumpWhere: 'Dump 条件',
  user: '指定用户',
  excludeSysDbs: '排除系统库',
  limitStart: '起始行',
  limitStop: '结束行',
  firstChar: '首字符',
  lastChar: '末字符',
  sqlQuery: '自定义 SQL',
  sqlShell: 'SQL Shell',
  sqlFile: 'SQL 文件',

  // Brute
  commonTables: '爆破通用表名',
  commonColumns: '爆破通用列名',
  commonFiles: '爆破通用文件',

  // UDF
  udfInject: 'UDF 注入',
  shLib: '共享库路径',

  // Filesystem
  fileRead: '读取文件',
  fileWrite: '写入文件',
  fileDest: '目标路径',

  // Takeover
  osCmd: '执行 OS 命令',
  osShell: 'OS Shell',
  osPwn: 'OS Pwn（Meterpreter）',
  osSmb: 'SMB',
  osBof: 'Buffer Overflow',
  privEsc: '权限提升',
  msfPath: 'MSF 路径',
  tmpPath: '临时目录',

  // Windows
  regRead: '读注册表',
  regAdd: '添加注册表',
  regDel: '删除注册表',
  regKey: '注册表键',
  regVal: '值名',
  regData: '值数据',
  regType: '值类型',

  // General
  trafficFile: '流量文件',
  abortOnEmpty: '空响应中止',
  answers: '预设答案',
  batch: '批处理模式',
  base64Parameter: 'Base64 参数',
  base64Safe: 'Base64 安全模式',
  binaryFields: '二进制字段',
  charset: '字符集',
  checkInternet: '检查网络',
  cleanup: '清理 sqlmap 数据',
  crawlDepth: '爬虫深度',
  crawlExclude: '爬虫排除',
  csvDel: 'CSV 分隔符',
  dumpFile: 'Dump 文件',
  dumpFormat: 'Dump 格式',
  encoding: '编码',
  eta: '显示 ETA',
  flushSession: '清空会话',
  forms: '解析表单',
  freshQueries: '全新查询',
  googlePage: 'Google 页码',
  harFile: 'HAR 文件',
  hexConvert: '十六进制转换',
  outputDir: '输出目录',
  parseErrors: '解析报错',
  postprocess: '后处理脚本',
  preprocess: '预处理脚本',
  repair: '修复',
  reportJson: 'JSON 报告',
  saveConfig: '保存配置',
  scope: '爬虫范围',
  skipHeuristics: '跳过启发式',
  skipWaf: '跳过 WAF 检测',
  testFilter: '测试过滤',
  testSkip: '测试跳过',
  timeLimit: '时间限制',
  unsafeNaming: '不安全命名',
  webRoot: 'Web Root',

  // Misc
  alert: '告警音',
  beep: '完成蜂鸣',
  dependencies: '检查依赖',
  disableColoring: '禁用颜色',
  disableHashing: '禁用哈希',
  listTampers: '列出 Tamper',
  noLogging: '禁用日志',
  noTruncate: '不截断输出',
  offline: '离线模式',
  purge: '清空输出目录',
  resultsFile: '结果文件',
  tmpDir: '临时目录',
  unstable: '不稳定模式',
  updateAll: '更新全部',
  wizard: '向导模式',
  verbose: '详细级别',
}

// 默认开启的选项（针对典型 SQL 注入测试）
export const DEFAULT_OPTIONS: Record<string, unknown> = {
  url: '',
  batch: true,
  level: 1,
  risk: 1,
  technique: 'BEUSTQ',
  getBanner: true,
  getCurrentUser: true,
  getCurrentDb: true,
  isDba: true,
  threads: 1,
}

// ============================================================
// 预设模板 - 一键便捷测试
// ============================================================

export interface PresetTemplate {
  key: string
  name: string
  description: string
  icon: string  // 图标标识，组件内映射
  options: Record<string, unknown>
}

// 4 个常用预设模板（按使用频率排序）
export const PRESET_TEMPLATES: PresetTemplate[] = [
  {
    key: 'quick-detect',
    name: '快速检测',
    description: 'level=1/risk=1，仅 GET，最快速度判断是否存在注入点',
    icon: 'thunderbolt',
    options: {
      url: '',
      batch: true,
      level: 1,
      risk: 1,
      technique: 'BEUSTQ',
      getBanner: true,
      getCurrentUser: true,
      getCurrentDb: true,
      isDba: true,
      threads: 1,
    },
  },
  {
    key: 'deep-scan',
    name: '深度扫描',
    description: 'level=5/risk=3，覆盖 COOKIE/UA/REFERER/HOST，HTTP 头注入也能识别',
    icon: 'radar',
    options: {
      url: '',
      batch: true,
      level: 5,
      risk: 3,
      technique: 'BEUSTQ',
      getBanner: true,
      getCurrentUser: true,
      getCurrentDb: true,
      isDba: true,
      getUsers: true,
      getPasswordHashes: true,
      getPrivileges: true,
      getRoles: true,
      getDbs: true,
      getTables: true,
      getColumns: true,
      getSchema: true,
      getCount: true,
      threads: 4,
    },
  },
  {
    key: 'full-enum',
    name: '全功能枚举',
    description: 'banner/user/db/tables/columns/dump 全开，最大数据提取',
    icon: 'database',
    options: {
      url: '',
      batch: true,
      level: 3,
      risk: 2,
      technique: 'BEUSTQ',
      getBanner: true,
      getCurrentUser: true,
      getCurrentDb: true,
      getHostname: true,
      isDba: true,
      getUsers: true,
      getPasswordHashes: true,
      getPrivileges: true,
      getRoles: true,
      getDbs: true,
      getTables: true,
      getColumns: true,
      getSchema: true,
      getCount: true,
      dumpAll: true,
      threads: 2,
    },
  },
  {
    key: 'union-only',
    name: 'Union 专用',
    description: '只使用 UNION 技术快速 dump 表数据，适合已知 UNION 注入点',
    icon: 'union',
    options: {
      url: '',
      batch: true,
      level: 1,
      risk: 1,
      technique: 'U',
      getBanner: true,
      getCurrentDb: true,
      getTables: true,
      getColumns: true,
      threads: 4,
    },
  },
]
