package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"

	"skryx/scanner/internal/version"
)

// Config 扫描引擎全局配置。
// 优先级：默认值 < config.yaml < .env.local < 进程环境变量。
// 敏感项只从 .env.local 或环境变量读取，不写入代码与 config.yaml。
type Config struct {
	Version     string `koanf:"version"`
	LogLevel    string `koanf:"log_level"`
	Concurrency int    `koanf:"concurrency"`
	MaxTasks    int    `koanf:"max_tasks"`
	Timeout     int    `koanf:"timeout"`
	RetryTimes  int    `koanf:"retry_times"`

	BindHost      string `koanf:"bind_host"`
	APIPort       int    `koanf:"api_port"`
	ProxyPort     int    `koanf:"proxy_port"`
	ProxyBindHost string `koanf:"proxy_bind_host"`
	EgressPort    int    `koanf:"egress_port"`
	ScanWorkers   int    `koanf:"scan_workers"`

	ProxyCACert string `koanf:"proxy_ca_cert"`
	ProxyCAKey  string `koanf:"proxy_ca_key"`

	PostgreSQL PostgreSQLConfig `koanf:"postgresql"`

	UserAgent string `koanf:"user_agent"`
	MaxDepth  int    `koanf:"max_depth"`
	MaxPages  int    `koanf:"max_pages"`
	RateLimit int    `koanf:"rate_limit"`

	NucleiPath           string `koanf:"nuclei_path"`
	KatanaPath           string `koanf:"katana_path"`
	TemplatesDir         string `koanf:"templates_dir"`
	OfficialTemplatesDir string `koanf:"official_templates_dir"`
	NucleiRateLimit      int    `koanf:"nuclei_rate_limit"`
	NucleiConcurrency    int    `koanf:"nuclei_concurrency"`

	// SQLMap 受控利用：外部安装，不在仓库内分发；为空时该模块不可用。
	SQLMapCLI       string `koanf:"sqlmap_cli"`
	SQLMapPython    string `koanf:"sqlmap_python"`
	SQLMapOutputDir string `koanf:"sqlmap_output_dir"`

	OutputDir    string `koanf:"output_dir"`
	OutputFormat string `koanf:"output_format"`

	// 证据链：内容寻址存储根目录、单条上限与保留天数。
	EvidenceDir           string `koanf:"evidence_dir"`
	EvidenceMaxBytes      int64  `koanf:"evidence_max_bytes"`
	EvidenceRetentionDays int    `koanf:"evidence_retention_days"`

	// OAST：默认仅回环监听，公网接入必须显式允许。
	OASTEnabled     bool   `koanf:"oast_enabled"`
	OASTDomain      string `koanf:"oast_domain"`
	OASTDNSAddr     string `koanf:"oast_dns_addr"`
	OASTHTTPAddr    string `koanf:"oast_http_addr"`
	OASTAnswerIP    string `koanf:"oast_answer_ip"`
	OASTTTLHours    int    `koanf:"oast_ttl_hours"`
	OASTAllowPublic bool   `koanf:"oast_allow_public"`

	ReportRetention int `koanf:"report_retention"`

	// 防护数据面：HTTP/HTTPS 数据口、管理口、管理令牌与配置热加载间隔。
	ShieldHTTPAddr       string `koanf:"shield_http_addr"`
	ShieldHTTPSAddr      string `koanf:"shield_https_addr"`
	ShieldAdminAddr      string `koanf:"shield_admin_addr"`
	ShieldAdminTokenFile string `koanf:"shield_admin_token_file"`
	ShieldReloadSeconds  int    `koanf:"shield_reload_seconds"`

	// 数据面 TLS：静态证书目录、ACME 签发与公网绑定开关。
	// 未显式允许公网时，两个数据口都必须是回环地址。
	ShieldCertDir       string `koanf:"shield_cert_dir"`
	ShieldACMEEnabled   bool   `koanf:"shield_acme_enabled"`
	ShieldACMEEmail     string `koanf:"shield_acme_email"`
	ShieldACMECacheDir  string `koanf:"shield_acme_cache_dir"`
	ShieldACMEDirectory string `koanf:"shield_acme_directory"`
	ShieldAllowPublic   bool   `koanf:"shield_allow_public"`

	// 管理台登录：会话时长、空闲超时、失败锁定、跨站来源与可信代理白名单。
	AuthSessionTTLHours    int      `koanf:"auth_session_ttl_hours"`
	AuthSessionIdleMinutes int      `koanf:"auth_session_idle_minutes"`
	AuthMaxAttempts        int      `koanf:"auth_max_attempts"`
	AuthLockoutMinutes     int      `koanf:"auth_lockout_minutes"`
	AuthAllowedHosts       []string `koanf:"auth_allowed_hosts"`
	AuthAllowedOrigins     []string `koanf:"auth_allowed_origins"`
	AuthTrustedProxies     []string `koanf:"auth_trusted_proxies"`
	DashboardPort          int      `koanf:"dashboard_port"`

	// 告警与自检：webhook、dead-man 心跳、评估间隔与内置阈值。
	AlertEnabled         bool   `koanf:"alert_enabled"`
	AlertIntervalSeconds int    `koanf:"alert_interval_seconds"`
	AlertWebhookURL      string `koanf:"alert_webhook_url"`
	AlertDeadManURL      string `koanf:"alert_dead_man_url"`
	AlertShieldRequired  bool   `koanf:"alert_shield_required"`
	AlertQueueBacklog    int    `koanf:"alert_queue_backlog"`
	AlertEvidenceQuota   int64  `koanf:"alert_evidence_quota_bytes"`

	// PGSSLMode 控制 PostgreSQL 连接加密；远程数据库必须显式设置。
	PGSSLMode string `koanf:"pg_sslmode"`
}

type PostgreSQLConfig struct {
	Host     string `koanf:"host"`
	Port     int    `koanf:"port"`
	User     string `koanf:"user"`
	Password string `koanf:"password"`
	DBName   string `koanf:"dbname"`
}

var (
	instance *Config
	loadErr  error
	once     sync.Once
)

func defaultNucleiPath() string {
	if runtime.GOOS == "windows" {
		return "./bin/nuclei.exe"
	}
	return "./bin/nuclei"
}

func defaultKatanaPath() string {
	if runtime.GOOS == "windows" {
		return "./bin/katana.exe"
	}
	return "./bin/katana"
}

func defaults() *Config {
	return &Config{
		Version:     version.String(),
		LogLevel:    "info",
		Concurrency: 500,
		MaxTasks:    10000,
		Timeout:     10,
		RetryTimes:  3,

		BindHost:      "127.0.0.1",
		APIPort:       8082,
		ProxyPort:     8083,
		ProxyBindHost: "127.0.0.1",
		EgressPort:    8085,
		ScanWorkers:   2,

		ProxyCACert: "./certs/ca.crt",
		ProxyCAKey:  "./certs/ca.key",

		UserAgent: "Skryx-Scanner/3.0",
		MaxDepth:  3,
		MaxPages:  500,
		RateLimit: 100,

		NucleiPath:           defaultNucleiPath(),
		KatanaPath:           defaultKatanaPath(),
		TemplatesDir:         "./templates/custom",
		OfficialTemplatesDir: "./templates/nuclei-templates-10.5.4",
		NucleiRateLimit:      150,
		NucleiConcurrency:    25,

		SQLMapCLI:       "",
		SQLMapPython:    "python",
		SQLMapOutputDir: "./data/sqlmap",

		OutputDir:    "./reports/",
		OutputFormat: "json",

		EvidenceDir:           "./data/evidence",
		EvidenceMaxBytes:      8 << 20,
		EvidenceRetentionDays: 365,

		OASTEnabled:  true,
		OASTDomain:   "oast.skryx.local",
		OASTDNSAddr:  "127.0.0.1:5353",
		OASTHTTPAddr: "127.0.0.1:8086",
		OASTAnswerIP: "127.0.0.1",
		OASTTTLHours: 24,

		ReportRetention: 200,

		ShieldHTTPAddr:       "127.0.0.1:8088",
		ShieldHTTPSAddr:      "127.0.0.1:8443",
		ShieldAdminAddr:      "127.0.0.1:8084",
		ShieldAdminTokenFile: "./data/shield/admin.token",
		ShieldReloadSeconds:  5,

		ShieldCertDir:      "./data/shield/certs",
		ShieldACMECacheDir: "./data/shield/acme",

		AuthSessionTTLHours:    12,
		AuthSessionIdleMinutes: 30,
		AuthMaxAttempts:        5,
		AuthLockoutMinutes:     15,
		DashboardPort:          4000,
		PGSSLMode:              "disable",

		AlertEnabled:         true,
		AlertIntervalSeconds: 30,
		AlertQueueBacklog:    1000,
		AlertEvidenceQuota:   20 << 30,

		PostgreSQL: PostgreSQLConfig{
			Host:   "localhost",
			Port:   5432,
			User:   "postgres",
			DBName: "skryx",
		},
	}
}

// Load 从默认值、config.yaml、.env.local 与进程环境变量加载配置（单例）。
func Load() (*Config, error) {
	once.Do(func() {
		instance, loadErr = load(".", "..")
	})
	return instance, loadErr
}

// load 按目录顺序查找 config.yaml 与 .env.local，便于从项目根目录或引擎目录启动。
// 配置文件存在但解析失败时返回错误，不再静默回落默认值。
func load(dirs ...string) (*Config, error) {
	cfg := defaults()
	dotenv := readDotEnv(dirs...)

	k := koanf.New(".")
	for _, dir := range dirs {
		path := filepath.Join(dir, "config.yaml")
		if _, err := os.Stat(path); err != nil {
			continue
		}
		if err := k.Load(file.Provider(path), yaml.Parser()); err != nil {
			return nil, fmt.Errorf("解析配置文件 %s 失败: %w", path, err)
		}
		if err := k.Unmarshal("", cfg); err != nil {
			return nil, fmt.Errorf("应用配置文件 %s 失败: %w", path, err)
		}
		break
	}

	if value := lookupEnv(dotenv, "SKX_BIND_HOST", "BIND_HOST"); value != "" {
		cfg.BindHost = value
	}
	if value := envInt(dotenv, "SCANNER_API_PORT"); value > 0 {
		cfg.APIPort = value
	}
	if value := envInt(dotenv, "SCANNER_PROXY_PORT"); value > 0 {
		cfg.ProxyPort = value
	}
	if value := envInt(dotenv, "EGRESS_PORT"); value > 0 {
		cfg.EgressPort = value
	}
	if value := lookupEnv(dotenv, "SCANNER_PROXY_BIND_HOST", "PROXY_BIND_HOST"); value != "" {
		cfg.ProxyBindHost = value
	}
	if value := envInt(dotenv, "SCAN_WORKERS"); value > 0 {
		cfg.ScanWorkers = value
	}
	if value := lookupEnv(dotenv, "SKX_PG_HOST", "PG_HOST"); value != "" {
		cfg.PostgreSQL.Host = value
	}
	if value := envInt(dotenv, "PG_PORT"); value > 0 {
		cfg.PostgreSQL.Port = value
	}
	if value := lookupEnv(dotenv, "SKX_PG_USER", "PG_USER"); value != "" {
		cfg.PostgreSQL.User = value
	}
	if value := lookupEnv(dotenv, "SKX_PG_PASSWORD", "PG_PASSWORD"); value != "" {
		cfg.PostgreSQL.Password = value
	}
	if value := lookupEnv(dotenv, "SKX_PG_DB", "PG_DB"); value != "" {
		cfg.PostgreSQL.DBName = value
	}

	if value := lookupEnv(dotenv, "LOG_LEVEL"); value != "" {
		cfg.LogLevel = value
	}
	if value := envInt(dotenv, "CONCURRENCY"); value > 0 {
		cfg.Concurrency = value
	}
	if value := envInt(dotenv, "MAX_DEPTH"); value > 0 {
		cfg.MaxDepth = value
	}
	if value := envInt(dotenv, "TIMEOUT"); value > 0 {
		cfg.Timeout = value
	}
	if value := lookupEnv(dotenv, "NUCLEI_TEMPLATES_DIR"); value != "" {
		cfg.TemplatesDir = value
	}
	if value := lookupEnv(dotenv, "NUCLEI_PATH"); value != "" {
		cfg.NucleiPath = value
	}
	if value := lookupEnv(dotenv, "KATANA_PATH"); value != "" {
		cfg.KatanaPath = value
	}
	if value := lookupEnv(dotenv, "SQLMAP_CLI"); value != "" {
		cfg.SQLMapCLI = value
	}
	if value := lookupEnv(dotenv, "SQLMAP_PYTHON"); value != "" {
		cfg.SQLMapPython = value
	}
	if value := lookupEnv(dotenv, "SQLMAP_OUTPUT_DIR"); value != "" {
		cfg.SQLMapOutputDir = value
	}
	if value := envInt(dotenv, "REPORT_RETENTION"); value > 0 {
		cfg.ReportRetention = value
	}
	if value := lookupEnv(dotenv, "SHIELD_HTTP_ADDR"); value != "" {
		cfg.ShieldHTTPAddr = value
	}
	if value := lookupEnv(dotenv, "SHIELD_HTTPS_ADDR"); value != "" {
		cfg.ShieldHTTPSAddr = value
	}
	if value := lookupEnv(dotenv, "SHIELD_ADMIN_ADDR"); value != "" {
		cfg.ShieldAdminAddr = value
	}
	if value := lookupEnv(dotenv, "SHIELD_ADMIN_TOKEN_FILE"); value != "" {
		cfg.ShieldAdminTokenFile = value
	}
	if value := envInt(dotenv, "SHIELD_RELOAD_SECONDS"); value > 0 {
		cfg.ShieldReloadSeconds = value
	}
	if value := lookupEnv(dotenv, "SHIELD_CERT_DIR"); value != "" {
		cfg.ShieldCertDir = value
	}
	if value, ok := lookupBool(dotenv, "SHIELD_ACME_ENABLED"); ok {
		cfg.ShieldACMEEnabled = value
	}
	if value := lookupEnv(dotenv, "SHIELD_ACME_EMAIL"); value != "" {
		cfg.ShieldACMEEmail = value
	}
	if value := lookupEnv(dotenv, "SHIELD_ACME_CACHE_DIR"); value != "" {
		cfg.ShieldACMECacheDir = value
	}
	if value := lookupEnv(dotenv, "SHIELD_ACME_DIRECTORY"); value != "" {
		cfg.ShieldACMEDirectory = value
	}
	if value, ok := lookupBool(dotenv, "SHIELD_ALLOW_PUBLIC"); ok {
		cfg.ShieldAllowPublic = value
	}
	if value := lookupEnv(dotenv, "EVIDENCE_DIR"); value != "" {
		cfg.EvidenceDir = value
	}
	if value := envInt64(dotenv, "EVIDENCE_MAX_BYTES"); value > 0 {
		cfg.EvidenceMaxBytes = value
	}
	if value := envInt(dotenv, "EVIDENCE_RETENTION_DAYS"); value > 0 {
		cfg.EvidenceRetentionDays = value
	}
	if value, ok := lookupBool(dotenv, "OAST_ENABLED"); ok {
		cfg.OASTEnabled = value
	}
	if value := lookupEnv(dotenv, "OAST_DOMAIN"); value != "" {
		cfg.OASTDomain = value
	}
	if value := lookupEnv(dotenv, "OAST_DNS_ADDR"); value != "" {
		cfg.OASTDNSAddr = value
	}
	if value := lookupEnv(dotenv, "OAST_HTTP_ADDR"); value != "" {
		cfg.OASTHTTPAddr = value
	}
	if value := lookupEnv(dotenv, "OAST_ANSWER_IP"); value != "" {
		cfg.OASTAnswerIP = value
	}
	if value := envInt(dotenv, "OAST_TTL_HOURS"); value > 0 {
		cfg.OASTTTLHours = value
	}
	if value, ok := lookupBool(dotenv, "OAST_ALLOW_PUBLIC"); ok && value {
		cfg.OASTAllowPublic = true
	}

	if value := envInt(dotenv, "AUTH_SESSION_TTL_HOURS"); value > 0 {
		cfg.AuthSessionTTLHours = value
	}
	if value := envInt(dotenv, "AUTH_SESSION_IDLE_MINUTES"); value > 0 {
		cfg.AuthSessionIdleMinutes = value
	}
	if value := envInt(dotenv, "AUTH_MAX_ATTEMPTS"); value > 0 {
		cfg.AuthMaxAttempts = value
	}
	if value := envInt(dotenv, "AUTH_LOCKOUT_MINUTES"); value > 0 {
		cfg.AuthLockoutMinutes = value
	}
	if value := lookupEnv(dotenv, "AUTH_ALLOWED_HOSTS"); value != "" {
		cfg.AuthAllowedHosts = splitList(value)
	}
	if value := lookupEnv(dotenv, "AUTH_ALLOWED_ORIGINS"); value != "" {
		cfg.AuthAllowedOrigins = splitList(value)
	}
	if value := lookupEnv(dotenv, "AUTH_TRUSTED_PROXIES"); value != "" {
		cfg.AuthTrustedProxies = splitList(value)
	}
	if value := lookupEnv(dotenv, "PG_SSLMODE"); value != "" {
		cfg.PGSSLMode = value
	}
	if value := envInt(dotenv, "DASHBOARD_PORT"); value > 0 {
		cfg.DashboardPort = value
	}
	if value, ok := lookupBool(dotenv, "ALERT_ENABLED"); ok {
		cfg.AlertEnabled = value
	}
	if value := envInt(dotenv, "ALERT_INTERVAL_SECONDS"); value > 0 {
		cfg.AlertIntervalSeconds = value
	}
	if value := lookupEnv(dotenv, "ALERT_WEBHOOK_URL"); value != "" {
		cfg.AlertWebhookURL = value
	}
	if value := lookupEnv(dotenv, "ALERT_DEADMAN_URL", "ALERT_DEAD_MAN_URL"); value != "" {
		cfg.AlertDeadManURL = value
	}
	if value, ok := lookupBool(dotenv, "ALERT_SHIELD_REQUIRED"); ok {
		cfg.AlertShieldRequired = value
	}
	if value := envInt(dotenv, "ALERT_QUEUE_BACKLOG"); value > 0 {
		cfg.AlertQueueBacklog = value
	}
	if value := envInt64(dotenv, "ALERT_EVIDENCE_QUOTA_BYTES"); value > 0 {
		cfg.AlertEvidenceQuota = value
	}
	return cfg, nil
}

// Validate 校验关键配置。缺失或非法项一次性汇总返回，避免以静默降级状态启动。
func (c *Config) Validate() error {
	problems := make([]string, 0, 8)
	if c.APIPort < 1 || c.APIPort > 65535 {
		problems = append(problems, "api_port 必须在 1-65535 之间")
	}
	if c.ProxyPort < 1 || c.ProxyPort > 65535 {
		problems = append(problems, "proxy_port 必须在 1-65535 之间")
	}
	if c.APIPort == c.ProxyPort {
		problems = append(problems, "api_port 与 proxy_port 不能相同")
	}
	if c.EgressPort < 1 || c.EgressPort > 65535 {
		problems = append(problems, "egress_port 必须在 1-65535 之间")
	}
	if c.EgressPort == c.APIPort || c.EgressPort == c.ProxyPort {
		problems = append(problems, "egress_port 不能与 api_port 或 proxy_port 相同")
	}
	if c.ProxyBindHost == "" {
		problems = append(problems, "proxy_bind_host 不能为空")
	}
	if !isLoopbackHost(c.BindHost) {
		problems = append(problems, "bind_host 必须为回环地址；控制面不提供公网监听")
	}
	if !isLoopbackHost(c.ProxyBindHost) {
		problems = append(problems, "proxy_bind_host 必须为回环地址；被动代理不提供公网监听")
	}
	if c.PostgreSQL.Host == "" || c.PostgreSQL.User == "" || c.PostgreSQL.DBName == "" {
		problems = append(problems, "postgresql 的 host/user/dbname 不能为空")
	}
	if c.PostgreSQL.Port < 1 || c.PostgreSQL.Port > 65535 {
		problems = append(problems, "postgresql.port 必须在 1-65535 之间")
	}
	if c.PostgreSQL.Password == "" {
		problems = append(problems, "postgresql.password 为空，请在 .env.local 配置 PG_PASSWORD")
	}
	if c.ScanWorkers < 1 || c.ScanWorkers > 16 {
		problems = append(problems, "scan_workers 必须在 1-16 之间")
	}
	if c.Concurrency < 1 {
		problems = append(problems, "concurrency 必须大于 0")
	}
	if c.MaxDepth < 1 {
		problems = append(problems, "max_depth 必须大于 0")
	}
	if strings.TrimSpace(c.EvidenceDir) == "" {
		problems = append(problems, "evidence_dir 不能为空")
	}
	if c.EvidenceMaxBytes < 1 || c.EvidenceMaxBytes > 64<<20 {
		problems = append(problems, "evidence_max_bytes 必须在 1-67108864 之间")
	}
	if c.EvidenceRetentionDays < 1 || c.EvidenceRetentionDays > 3650 {
		problems = append(problems, "evidence_retention_days 必须在 1-3650 之间")
	}
	if c.OASTTTLHours < 1 || c.OASTTTLHours > 168 {
		problems = append(problems, "oast_ttl_hours 必须在 1-168 之间")
	}
	if strings.TrimSpace(c.SQLMapCLI) != "" {
		if strings.TrimSpace(c.SQLMapPython) == "" {
			problems = append(problems, "sqlmap_cli 已配置时必须提供 sqlmap_python")
		}
		if strings.TrimSpace(c.SQLMapOutputDir) == "" {
			problems = append(problems, "sqlmap_output_dir 不能为空")
		}
	}
	if c.OASTEnabled {
		if !validOASTDomain(c.OASTDomain) {
			problems = append(problems, "oast_domain 必须为合法小写域名且至少包含一个点")
		}
		if ip := net.ParseIP(c.OASTAnswerIP); ip == nil {
			problems = append(problems, "oast_answer_ip 必须为合法 IP")
		}
		for label, address := range map[string]string{"oast_dns_addr": c.OASTDNSAddr, "oast_http_addr": c.OASTHTTPAddr} {
			host, portText, err := net.SplitHostPort(address)
			if err != nil {
				problems = append(problems, label+" 必须为 host:port")
				continue
			}
			port, err := strconv.Atoi(portText)
			if err != nil || port < 1 || port > 65535 {
				problems = append(problems, label+" 端口必须在 1-65535 之间")
				continue
			}
			if !c.OASTAllowPublic && !isLoopbackHost(host) {
				problems = append(problems, label+" 默认为回环地址；公网接入必须显式设置 OAST_ALLOW_PUBLIC=true")
			}
			if port == c.APIPort || port == c.ProxyPort || port == c.EgressPort {
				problems = append(problems, label+" 不能与 api_port、proxy_port 或 egress_port 相同")
			}
		}
	}
	problems = append(problems, validateShieldConfig(c)...)
	problems = append(problems, validateAlertConfig(c)...)
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// validateShieldConfig 校验防护数据面监听、TLS 与公网绑定配置。
// 公网绑定必须显式允许；TLS 材料是否存在由 shield 启动阶段校验，缺失时拒绝启动。
func validateShieldConfig(c *Config) []string {
	problems := make([]string, 0, 10)
	httpHost, _, httpOK := splitListenAddr(c.ShieldHTTPAddr)
	if !httpOK {
		problems = append(problems, "shield_http_addr 必须为 host:port")
	}
	httpsHost, _, httpsOK := splitListenAddr(c.ShieldHTTPSAddr)
	if !httpsOK {
		problems = append(problems, "shield_https_addr 必须为 host:port")
	}
	adminHost, _, adminOK := splitListenAddr(c.ShieldAdminAddr)
	if !adminOK {
		problems = append(problems, "shield_admin_addr 必须为 host:port")
	}
	if httpOK && !c.ShieldAllowPublic && !isLoopbackHost(httpHost) {
		problems = append(problems, "shield_http_addr 默认为回环地址；公网监听必须显式设置 SHIELD_ALLOW_PUBLIC=true")
	}
	if httpsOK && !c.ShieldAllowPublic && !isLoopbackHost(httpsHost) {
		problems = append(problems, "shield_https_addr 默认为回环地址；公网监听必须显式设置 SHIELD_ALLOW_PUBLIC=true")
	}
	if adminOK && !isLoopbackHost(adminHost) {
		problems = append(problems, "shield_admin_addr 必须为回环地址")
	}
	addresses := map[string]string{
		"shield_http_addr":  c.ShieldHTTPAddr,
		"shield_https_addr": c.ShieldHTTPSAddr,
		"shield_admin_addr": c.ShieldAdminAddr,
	}
	for _, pair := range [][2]string{
		{"shield_http_addr", "shield_https_addr"},
		{"shield_http_addr", "shield_admin_addr"},
		{"shield_https_addr", "shield_admin_addr"},
	} {
		if addresses[pair[0]] == addresses[pair[1]] {
			problems = append(problems, pair[0]+" 与 "+pair[1]+" 不能相同")
		}
	}
	if c.ShieldReloadSeconds < 1 || c.ShieldReloadSeconds > 300 {
		problems = append(problems, "shield_reload_seconds 必须在 1-300 之间")
	}
	if strings.TrimSpace(c.ShieldAdminTokenFile) == "" {
		problems = append(problems, "shield_admin_token_file 不能为空")
	}
	if strings.TrimSpace(c.ShieldCertDir) == "" {
		problems = append(problems, "shield_cert_dir 不能为空")
	}
	if c.ShieldACMEEnabled {
		email := strings.TrimSpace(c.ShieldACMEEmail)
		if email == "" || strings.Count(email, "@") != 1 || strings.ContainsAny(email, " \t") {
			problems = append(problems, "shield_acme_enabled 已启用时必须提供合法 shield_acme_email")
		}
		if strings.TrimSpace(c.ShieldACMECacheDir) == "" {
			problems = append(problems, "shield_acme_cache_dir 不能为空")
		}
		if directory := strings.TrimSpace(c.ShieldACMEDirectory); directory != "" {
			parsed, err := url.Parse(directory)
			if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
				problems = append(problems, "shield_acme_directory 必须为 https URL")
			}
		}
	}
	return problems
}

// validateAlertConfig 校验告警通道、dead-man 与内置阈值。
func validateAlertConfig(c *Config) []string {
	problems := make([]string, 0, 4)
	if c.AlertIntervalSeconds < 5 || c.AlertIntervalSeconds > 300 {
		problems = append(problems, "alert_interval_seconds 必须在 5-300 之间")
	}
	for label, raw := range map[string]string{
		"alert_webhook_url":  c.AlertWebhookURL,
		"alert_dead_man_url": c.AlertDeadManURL,
	} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		parsed, err := url.Parse(raw)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			problems = append(problems, label+" 必须为 http/https URL")
		}
	}
	if c.AlertQueueBacklog < 1 || c.AlertQueueBacklog > 1000000 {
		problems = append(problems, "alert_queue_backlog 必须在 1-1000000 之间")
	}
	if c.AlertEvidenceQuota < 0 {
		problems = append(problems, "alert_evidence_quota_bytes 不能为负")
	}
	return problems
}

// splitListenAddr 拆分监听地址并校验端口范围。
func splitListenAddr(address string) (string, int, bool) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return "", 0, false
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return host, 0, false
	}
	return host, port, true
}

// ShieldPublicBinding 判断数据面是否监听非回环地址。
// 公网绑定时 shield 启动流程还会强制校验 TLS 材料与已验证域名。
func (c *Config) ShieldPublicBinding() bool {
	for _, address := range []string{c.ShieldHTTPAddr, c.ShieldHTTPSAddr} {
		host, _, ok := splitListenAddr(address)
		if !ok || !isLoopbackHost(host) {
			return true
		}
	}
	return false
}

// ShieldHTTPSPort 返回 HTTPS 数据口端口，用于 HTTP 跳转拼接。
func (c *Config) ShieldHTTPSPort() int {
	if _, port, ok := splitListenAddr(c.ShieldHTTPSAddr); ok {
		return port
	}
	return 443
}

// validOASTDomain 限制 OAST 区域为合法小写域名，避免把区域委托误配到外部域名。
func validOASTDomain(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) < 3 || len(value) > 253 || !strings.Contains(value, ".") {
		return false
	}
	if strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") || strings.Contains(value, "..") {
		return false
	}
	for _, char := range value {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '.' && char != '-' {
			return false
		}
	}
	return true
}

// splitList 解析逗号分隔的配置项，忽略空白项。
func splitList(value string) []string {
	items := strings.Split(value, ",")
	out := make([]string, 0, len(items))
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// readDotEnv 读取目录下的 .env.local，供启动脚本与引擎共用同一份配置。
func readDotEnv(dirs ...string) map[string]string {
	for _, dir := range dirs {
		path := filepath.Join(dir, ".env.local")
		fileHandle, err := os.Open(path)
		if err != nil {
			continue
		}
		values := parseDotEnv(fileHandle)
		_ = fileHandle.Close()
		return values
	}
	return map[string]string{}
}

func parseDotEnv(reader io.Reader) map[string]string {
	values := make(map[string]string)
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		values[key] = strings.Trim(strings.TrimSpace(value), `"'`)
	}
	return values
}

// lookupEnv 先查进程环境变量，再查 .env.local，保证外部覆盖始终优先。
func lookupEnv(dotenv map[string]string, keys ...string) string {
	for _, key := range keys {
		if value, ok := os.LookupEnv(key); ok && value != "" {
			return value
		}
	}
	for _, key := range keys {
		if value := dotenv[key]; value != "" {
			return value
		}
	}
	return ""
}

func envInt(dotenv map[string]string, keys ...string) int {
	value := lookupEnv(dotenv, keys...)
	if value == "" {
		return 0
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0
	}
	return parsed
}

// envInt64 读取 64 位整数配置，非法值按未设置处理。
func envInt64(dotenv map[string]string, keys ...string) int64 {
	value := lookupEnv(dotenv, keys...)
	if value == "" {
		return 0
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0
	}
	return parsed
}

// lookupBool 读取布尔配置，返回是否存在合法取值。
func lookupBool(dotenv map[string]string, keys ...string) (bool, bool) {
	value := lookupEnv(dotenv, keys...)
	if value == "" {
		return false, false
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, false
	}
	return parsed, true
}

// PostgreSQLDSN 构造 pgx 连接串。
func (c *Config) PostgreSQLDSN() string {
	sslMode := strings.TrimSpace(c.PGSSLMode)
	if sslMode == "" {
		sslMode = "disable"
	}
	return "host=" + c.PostgreSQL.Host +
		" port=" + strconv.Itoa(c.PostgreSQL.Port) +
		" user=" + c.PostgreSQL.User +
		" password=" + c.PostgreSQL.Password +
		" dbname=" + c.PostgreSQL.DBName +
		" sslmode=" + sslMode
}

// isLoopbackHost 判断监听地址是否仅限本机；空地址与通配地址均视为非回环。
func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
