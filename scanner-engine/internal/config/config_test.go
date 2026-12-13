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

	cfg := load(dir)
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

	cfg := load(t.TempDir())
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
