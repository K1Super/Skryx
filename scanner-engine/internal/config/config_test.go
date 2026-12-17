package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseDotEnv(t *testing.T) {
	input := strings.Join([]string{
		"# comment",
		"",
		"PG_PASSWORD=secret",
		"export BIND_HOST=127.0.0.1",
		`QUOTED="quoted value"`,
		"SINGLE='single'",
		"WITH_EQUALS=a=b",
		"NO_VALUE",
	}, "\n")

	values := parseDotEnv(strings.NewReader(input))
	if values["PG_PASSWORD"] != "secret" {
		t.Fatalf("PG_PASSWORD = %q", values["PG_PASSWORD"])
	}
	if values["BIND_HOST"] != "127.0.0.1" {
		t.Fatalf("BIND_HOST = %q", values["BIND_HOST"])
	}
	if values["QUOTED"] != "quoted value" || values["SINGLE"] != "single" {
		t.Fatalf("quotes not trimmed: %#v", values)
	}
	if values["WITH_EQUALS"] != "a=b" {
		t.Fatalf("WITH_EQUALS = %q", values["WITH_EQUALS"])
	}
	if _, ok := values["NO_VALUE"]; ok {
		t.Fatalf("line without '=' should be ignored")
	}
}

func TestLoadPrecedence(t *testing.T) {
	dir := t.TempDir()
	yamlConfig := strings.Join([]string{
		"bind_host: 0.0.0.0",
		"api_port: 18082",
		"postgresql:",
		"  password: yaml-pass",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(yamlConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	dotenv := strings.Join([]string{
		"SCANNER_API_PORT=19082",
		"BIND_HOST=10.0.0.5",
		"PG_PASSWORD=dotenv-pass",
		"MAX_DEPTH=7",
		"NUCLEI_PATH=./custom/nuclei.exe",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, ".env.local"), []byte(dotenv), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("SKX_PG_PASSWORD", "env-pass")
	t.Setenv("BIND_HOST", "")

	cfg, err := load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.BindHost != "10.0.0.5" {
		t.Fatalf("BindHost = %q, want dotenv override", cfg.BindHost)
	}
	if cfg.APIPort != 19082 {
		t.Fatalf("APIPort = %d, want dotenv override", cfg.APIPort)
	}
	if cfg.PostgreSQL.Password != "env-pass" {
		t.Fatalf("Password = %q, want process env override", cfg.PostgreSQL.Password)
	}
	if cfg.MaxDepth != 7 || cfg.NucleiPath != "./custom/nuclei.exe" {
		t.Fatalf("scanner env overrides not applied: %#v", cfg)
	}
}

func TestLoadDefaultsWithoutCredentials(t *testing.T) {
	t.Setenv("SKX_PG_PASSWORD", "")
	t.Setenv("PG_PASSWORD", "")

	cfg, err := load(t.TempDir())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.BindHost != "127.0.0.1" {
		t.Fatalf("BindHost = %q", cfg.BindHost)
	}
	if cfg.APIPort != 8082 || cfg.ProxyPort != 8083 {
		t.Fatalf("unexpected defaults: %#v", cfg)
	}
	if cfg.PostgreSQL.Password != "" {
		t.Fatalf("password must not have a built-in default")
	}
}

func TestPostgreSQLDSN(t *testing.T) {
	cfg := defaults()
	cfg.PostgreSQL.Host = "db.local"
	cfg.PostgreSQL.Port = 5433
	cfg.PostgreSQL.User = "skryx"
	cfg.PostgreSQL.Password = "p@ss"
	cfg.PostgreSQL.DBName = "scan"

	dsn := cfg.PostgreSQLDSN()
	for _, fragment := range []string{"host=db.local", "port=5433", "user=skryx", "password=p@ss", "dbname=scan", "sslmode=disable"} {
		if !strings.Contains(dsn, fragment) {
			t.Fatalf("DSN missing %q: %s", fragment, dsn)
		}
	}
}

func TestValidateRejectsMissingPassword(t *testing.T) {
	cfg := defaults()
	cfg.PostgreSQL.Password = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate should reject empty postgresql password")
	}
}

func TestValidateAcceptsCompleteConfig(t *testing.T) {
	cfg := defaults()
	cfg.PostgreSQL.Password = "secret"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func validShieldConfig() *Config {
	cfg := defaults()
	cfg.PostgreSQL.Password = "secret"
	return cfg
}

// TestValidateShieldPublicBinding 验证公网绑定必须显式允许，且管理口永远只允许回环。
func TestValidateShieldPublicBinding(t *testing.T) {
	cfg := validShieldConfig()
	cfg.ShieldHTTPAddr = "0.0.0.0:80"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "SHIELD_ALLOW_PUBLIC") {
		t.Fatalf("未显式允许公网时必须拒绝: %v", err)
	}

	cfg = validShieldConfig()
	cfg.ShieldHTTPSAddr = "0.0.0.0:443"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "SHIELD_ALLOW_PUBLIC") {
		t.Fatalf("HTTPS 非回环同样必须显式允许: %v", err)
	}

	cfg = validShieldConfig()
	cfg.ShieldAdminAddr = "0.0.0.0:8084"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "shield_admin_addr") {
		t.Fatalf("管理口必须拒绝非回环绑定: %v", err)
	}

	cfg = validShieldConfig()
	cfg.ShieldHTTPAddr = "0.0.0.0:80"
	cfg.ShieldHTTPSAddr = "0.0.0.0:443"
	cfg.ShieldAllowPublic = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("公开绑定应通过基础校验: %v", err)
	}
}

// TestValidateShieldTLSAndACME 验证 TLS/ACME 参数校验与地址冲突检测。
func TestValidateShieldTLSAndACME(t *testing.T) {
	cfg := validShieldConfig()
	cfg.ShieldACMEEnabled = true
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "shield_acme_email") {
		t.Fatalf("启用 ACME 但缺少邮箱必须拒绝: %v", err)
	}

	cfg = validShieldConfig()
	cfg.ShieldACMEEnabled = true
	cfg.ShieldACMEEmail = "ops@example.com"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("合法 ACME 配置应通过: %v", err)
	}

	cfg.ShieldACMEDirectory = "http://acme.invalid/directory"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "shield_acme_directory") {
		t.Fatalf("ACME 目录必须为 https: %v", err)
	}

	cfg = validShieldConfig()
	cfg.ShieldHTTPSAddr = cfg.ShieldHTTPAddr
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "不能相同") {
		t.Fatalf("数据口与管理口地址冲突必须拒绝: %v", err)
	}

	cfg = validShieldConfig()
	cfg.ShieldHTTPSAddr = "127.0.0.1:70000"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "shield_https_addr") {
		t.Fatalf("非法端口必须拒绝: %v", err)
	}

	cfg = validShieldConfig()
	cfg.ShieldCertDir = " "
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "shield_cert_dir") {
		t.Fatalf("证书目录不能为空: %v", err)
	}
}

func TestShieldPublicBindingAndHTTPSPort(t *testing.T) {
	cfg := defaults()
	if cfg.ShieldPublicBinding() {
		t.Fatal("默认配置不应判定为公网绑定")
	}
	cfg.ShieldHTTPSAddr = "0.0.0.0:443"
	if !cfg.ShieldPublicBinding() {
		t.Fatal("非回环 HTTPS 地址应判定为公网绑定")
	}
	if port := cfg.ShieldHTTPSPort(); port != 443 {
		t.Fatalf("port = %d", port)
	}
	cfg.ShieldHTTPSAddr = "127.0.0.1:8443"
	if port := cfg.ShieldHTTPSPort(); port != 8443 {
		t.Fatalf("port = %d", port)
	}
	cfg.ShieldHTTPSAddr = "broken"
	if port := cfg.ShieldHTTPSPort(); port != 443 {
		t.Fatalf("非法地址应回落到 443: %d", port)
	}
}
