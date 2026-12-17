package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/golang-migrate/migrate/v4"
	pgxmigrate "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

const migrationsSchema = "scanner"

// ErrSchemaOutdated 表示数据库尚未迁移或版本落后，调用方应提示执行 skryx migrate。
var ErrSchemaOutdated = errors.New("数据库 schema 未迁移或版本落后，请先执行 skryx migrate")

// Migrate 执行内嵌迁移到最新版本，是进程之外唯一的迁移入口。
func Migrate(ctx context.Context, dsn string) error {
	return migrateSchema(ctx, dsn)
}

// LatestVersion 返回内嵌迁移文件中的最高版本号。
func LatestVersion() (uint, error) {
	return latestMigrationVersion()
}

// VerifyVersion 只读校验数据库迁移版本，不创建 schema、不执行迁移。
// serve 与 shield 启动时调用，避免运行中自动改库。
func VerifyVersion(ctx context.Context, dsn string) error {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return fmt.Errorf("连接数据库校验迁移版本失败: %w", err)
	}
	defer func() { _ = conn.Close(ctx) }()

	var exists bool
	if err := conn.QueryRow(ctx,
		`SELECT to_regclass('scanner.schema_migrations') IS NOT NULL`).Scan(&exists); err != nil {
		return fmt.Errorf("检测迁移表失败: %w", err)
	}
	if !exists {
		return ErrSchemaOutdated
	}

	var version int64
	var dirty bool
	if err := conn.QueryRow(ctx,
		`SELECT version, dirty FROM scanner.schema_migrations LIMIT 1`).Scan(&version, &dirty); err != nil {
		return fmt.Errorf("读取迁移版本失败: %w", err)
	}
	if dirty {
		return errors.New("数据库迁移处于 dirty 状态，请先修复迁移记录并重新执行 skryx migrate")
	}

	latest, err := latestMigrationVersion()
	if err != nil {
		return err
	}
	if version < int64(latest) {
		return fmt.Errorf("%w：当前版本 %d，需要版本 %d", ErrSchemaOutdated, version, latest)
	}
	return nil
}

func latestMigrationVersion() (uint, error) {
	entries, err := migrationFiles.ReadDir("migrations")
	if err != nil {
		return 0, fmt.Errorf("读取迁移目录失败: %w", err)
	}
	var latest uint
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".up.sql") {
			continue
		}
		prefix, _, ok := strings.Cut(name, "_")
		if !ok {
			continue
		}
		value, err := strconv.ParseUint(prefix, 10, 64)
		if err != nil {
			continue
		}
		if uint(value) > latest {
			latest = uint(value)
		}
	}
	if latest == 0 {
		return 0, errors.New("未找到可用的迁移文件")
	}
	return latest, nil
}

// migrateSchema 使用 golang-migrate 接管 scanner schema 的版本化迁移。
// 迁移文件内嵌于二进制；无变更时视为成功。
func migrateSchema(ctx context.Context, dsn string) error {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return fmt.Errorf("打开迁移连接失败: %w", err)
	}
	defer func() { _ = db.Close() }()

	if _, err := db.ExecContext(ctx, `CREATE SCHEMA IF NOT EXISTS `+migrationsSchema); err != nil {
		return fmt.Errorf("创建 schema 失败: %w", err)
	}
	if err := prepareLegacyMigration(ctx, db); err != nil {
		return err
	}

	driver, err := pgxmigrate.WithInstance(db, &pgxmigrate.Config{
		SchemaName:            migrationsSchema,
		MigrationsTable:       "schema_migrations",
		MultiStatementEnabled: true,
	})
	if err != nil {
		return fmt.Errorf("初始化迁移驱动失败: %w", err)
	}

	source, err := iofs.New(migrationFiles, "migrations")
	if err != nil {
		return fmt.Errorf("加载迁移文件失败: %w", err)
	}

	runner, err := migrate.NewWithInstance("iofs", source, migrationsSchema, driver)
	if err != nil {
		return fmt.Errorf("初始化迁移器失败: %w", err)
	}
	if err := runner.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("执行数据库迁移失败: %w", err)
	}
	return nil
}

// prepareLegacyMigration 接管旧版数据库：
//   - 旧手写迁移表只有 version/applied_at，没有 golang-migrate 的 dirty 列
//   - 更早期的库可能连迁移表都不存在，但业务表已有数据
//
// 处理顺序：先按旧表版本判断是否需要执行一次历史数据归一（confirmed -> unverified），
// 再删除旧表，交给 golang-migrate 创建同名正式迁移表。
func prepareLegacyMigration(ctx context.Context, db *sql.DB) error {
	var legacy, dirty, results, statusUpdatedAt bool
	if err := db.QueryRowContext(ctx, `
		SELECT
			EXISTS (SELECT 1 FROM information_schema.tables
			        WHERE table_schema = $1 AND table_name = 'schema_migrations'),
			EXISTS (SELECT 1 FROM information_schema.columns
			        WHERE table_schema = $1 AND table_name = 'schema_migrations' AND column_name = 'dirty'),
			EXISTS (SELECT 1 FROM information_schema.tables
			        WHERE table_schema = $1 AND table_name = 'scan_results'),
			EXISTS (SELECT 1 FROM information_schema.columns
			        WHERE table_schema = $1 AND table_name = 'scan_results' AND column_name = 'status_updated_at')
	`, migrationsSchema).Scan(&legacy, &dirty, &results, &statusUpdatedAt); err != nil {
		return fmt.Errorf("检测旧迁移状态失败: %w", err)
	}
	// 已由 golang-migrate 接管，无需处理。
	if dirty {
		return nil
	}

	needNormalize := results
	if legacy {
		var applied bool
		if err := db.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM scanner.schema_migrations WHERE version = 1)`).Scan(&applied); err != nil {
			return fmt.Errorf("读取旧迁移版本失败: %w", err)
		}
		needNormalize = results && !applied
	}

	if needNormalize {
		// 早期 schema 可能尚未添加 status_updated_at，按实际列生成归一语句。
		setClause := "status = 'unverified', confidence = 'medium'"
		if statusUpdatedAt {
			setClause += ", status_updated_at = NULL"
		}
		if _, err := db.ExecContext(ctx,
			`UPDATE scanner.scan_results SET `+setClause+` WHERE status = 'confirmed'`); err != nil {
			return fmt.Errorf("执行历史数据归一失败: %w", err)
		}
	}
	if legacy {
		if _, err := db.ExecContext(ctx, `DROP TABLE scanner.schema_migrations`); err != nil {
			return fmt.Errorf("删除旧迁移表失败: %w", err)
		}
	}
	return nil
}
