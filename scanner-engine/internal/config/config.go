package config

import (
	"bufio"
	"io"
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

	BindHost  string `koanf:"bind_host"`
	APIPort   int    `koanf:"api_port"`
	ProxyPort int    `koanf:"proxy_port"`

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

	OutputDir    string `koanf:"output_dir"`
	OutputFormat string `koanf:"output_format"`

	ReportRetention int `koanf:"report_retention"`

	// 管理台登录：会话时长、失败锁定与跨站来源白名单。
	AuthSessionTTLHours int      `koanf:"auth_session_ttl_hours"`
	AuthMaxAttempts     int      `koanf:"auth_max_attempts"`
	AuthLockoutMinutes  int      `koanf:"auth_lockout_minutes"`
	AuthAllowedHosts    []string `koanf:"auth_allowed_hosts"`
	AuthAllowedOrigins  []string `koanf:"auth_allowed_origins"`
	DashboardPort       int      `koanf:"dashboard_port"`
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

		BindHost:  "127.0.0.1",
		APIPort:   8082,
		ProxyPort: 8083,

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

		OutputDir:    "./reports/",
		OutputFormat: "json",

		ReportRetention: 200,

		AuthSessionTTLHours: 12,
		AuthMaxAttempts:     5,
		AuthLockoutMinutes:  15,
		DashboardPort:       4000,

		PostgreSQL: PostgreSQLConfig{
			Host:   "localhost",
			Port:   5432,
			User:   "postgres",
			DBName: "skryx",
		},
	}
}

// Load 从默认值、config.yaml、.env.local 与进程环境变量加载配置（单例）。
func Load() *Config {
	once.Do(func() {
		instance = load(".", "..")
	})
	return instance
}

// load 按目录顺序查找 config.yaml 与 .env.local，便于从项目根目录或引擎目录启动。
func load(dirs ...string) *Config {
	cfg := defaults()
	dotenv := readDotEnv(dirs...)

	k := koanf.New(".")
	for _, dir := range dirs {
		path := filepath.Join(dir, "config.yaml")
		if _, err := os.Stat(path); err != nil {
			continue
		}
		if err := k.Load(file.Provider(path), yaml.Parser()); err == nil {
			_ = k.Unmarshal("", cfg)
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
	if value := envInt(dotenv, "REPORT_RETENTION"); value > 0 {
		cfg.ReportRetention = value
	}

	if value := envInt(dotenv, "AUTH_SESSION_TTL_HOURS"); value > 0 {
		cfg.AuthSessionTTLHours = value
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
	if value := envInt(dotenv, "DASHBOARD_PORT"); value > 0 {
		cfg.DashboardPort = value
	}
	return cfg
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

// PostgreSQLDSN 构造 pgx 连接串。
func (c *Config) PostgreSQLDSN() string {
	return "host=" + c.PostgreSQL.Host +
		" port=" + strconv.Itoa(c.PostgreSQL.Port) +
		" user=" + c.PostgreSQL.User +
		" password=" + c.PostgreSQL.Password +
		" dbname=" + c.PostgreSQL.DBName +
		" sslmode=disable"
}
