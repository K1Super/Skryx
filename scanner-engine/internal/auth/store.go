package auth

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// authStore 使用独立的小容量连接池访问管理员账户、会话与审计表。
// 与扫描数据连接池隔离，避免认证请求与扫描任务互相挤占连接。
type authStore struct {
	pool *pgxpool.Pool
}

func newAuthStore(ctx context.Context, dsn string) (*authStore, error) {
	poolConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("解析认证数据库连接失败: %w", err)
	}
	// 认证流量低且查询简单，限制连接数即可，避免与扫描连接池叠加占用数据库连接。
	poolConfig.MaxConns = 4
	poolConfig.MinConns = 1

	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, fmt.Errorf("创建认证数据库连接池失败: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("认证数据库连接失败: %w", err)
	}

	s := &authStore{pool: pool}
	if err := s.ensureSchema(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

func (s *authStore) close() {
	if s.pool != nil {
		s.pool.Close()
	}
}

func (s *authStore) ensureSchema(ctx context.Context) error {
	statements := []string{
		`CREATE SCHEMA IF NOT EXISTS scanner`,
		`CREATE TABLE IF NOT EXISTS scanner.admin_users (
			id uuid PRIMARY KEY,
			username text NOT NULL UNIQUE,
			password_hash text NOT NULL,
			created_at timestamptz NOT NULL DEFAULT now(),
			updated_at timestamptz NOT NULL DEFAULT now()
		)`,
		`CREATE TABLE IF NOT EXISTS scanner.admin_sessions (
			id uuid PRIMARY KEY,
			user_id uuid NOT NULL REFERENCES scanner.admin_users(id) ON DELETE CASCADE,
			token_hash text NOT NULL UNIQUE,
			remote_addr text NOT NULL DEFAULT '',
			user_agent text NOT NULL DEFAULT '',
			created_at timestamptz NOT NULL DEFAULT now(),
			expires_at timestamptz NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS admin_sessions_expires_at_idx ON scanner.admin_sessions (expires_at)`,
		`CREATE TABLE IF NOT EXISTS scanner.auth_audit_logs (
			id uuid PRIMARY KEY,
			actor text NOT NULL DEFAULT '',
			event text NOT NULL,
			method text NOT NULL DEFAULT '',
			path text NOT NULL DEFAULT '',
			status integer NOT NULL DEFAULT 0,
			remote_addr text NOT NULL DEFAULT '',
			user_agent text NOT NULL DEFAULT '',
			detail text NOT NULL DEFAULT '',
			created_at timestamptz NOT NULL DEFAULT now()
		)`,
		`CREATE INDEX IF NOT EXISTS auth_audit_logs_created_at_idx ON scanner.auth_audit_logs (created_at DESC)`,
	}
	for _, statement := range statements {
		if _, err := s.pool.Exec(ctx, statement); err != nil {
			return fmt.Errorf("初始化认证表失败: %w", err)
		}
	}
	return nil
}

func (s *authStore) initialized(ctx context.Context) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM scanner.admin_users)`).Scan(&exists)
	return exists, err
}

// createFirstUser 以单条原子语句保证并发初始化时只有一个请求成功。
func (s *authStore) createFirstUser(ctx context.Context, id, username, passwordHash string) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`INSERT INTO scanner.admin_users (id, username, password_hash)
		 SELECT $1, $2, $3
		 WHERE NOT EXISTS (SELECT 1 FROM scanner.admin_users)`,
		id, username, passwordHash)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

type storedUser struct {
	ID           string
	Username     string
	PasswordHash string
}

func (s *authStore) findUser(ctx context.Context, username string) (*storedUser, error) {
	user := &storedUser{}
	err := s.pool.QueryRow(ctx,
		`SELECT id, username, password_hash FROM scanner.admin_users WHERE username = $1`,
		username).Scan(&user.ID, &user.Username, &user.PasswordHash)
	if err != nil {
		return nil, err
	}
	return user, nil
}

func (s *authStore) updatePassword(ctx context.Context, userID, passwordHash string) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE scanner.admin_users SET password_hash = $2, updated_at = now() WHERE id = $1`,
		userID, passwordHash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

func (s *authStore) insertSession(ctx context.Context, id, userID, tokenHash, remoteAddr, userAgent string, expiresAt time.Time) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO scanner.admin_sessions (id, user_id, token_hash, remote_addr, user_agent, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		id, userID, tokenHash, remoteAddr, userAgent, expiresAt)
	return err
}

// sessionUser 按令牌哈希查询未过期会话所属的管理员。
func (s *authStore) sessionUser(ctx context.Context, tokenHash string, now time.Time) (userID, username string, err error) {
	err = s.pool.QueryRow(ctx,
		`SELECT u.id, u.username
		 FROM scanner.admin_sessions s
		 JOIN scanner.admin_users u ON u.id = s.user_id
		 WHERE s.token_hash = $1 AND s.expires_at > $2`,
		tokenHash, now).Scan(&userID, &username)
	return userID, username, err
}

func (s *authStore) deleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM scanner.admin_sessions WHERE token_hash = $1`, tokenHash)
	return err
}

func (s *authStore) deleteOtherSessions(ctx context.Context, userID, keepTokenHash string) error {
	_, err := s.pool.Exec(ctx,
		`DELETE FROM scanner.admin_sessions WHERE user_id = $1 AND token_hash <> $2`,
		userID, keepTokenHash)
	return err
}

// trimSessions 把单个管理员的会话数量限制在上限内，优先保留最新会话。
func (s *authStore) trimSessions(ctx context.Context, userID string, keep int) error {
	if keep < 1 {
		keep = 1
	}
	_, err := s.pool.Exec(ctx,
		`DELETE FROM scanner.admin_sessions
		 WHERE user_id = $1 AND id NOT IN (
			SELECT id FROM scanner.admin_sessions WHERE user_id = $1
			ORDER BY created_at DESC LIMIT $2
		 )`,
		userID, keep)
	return err
}

func (s *authStore) deleteExpiredSessions(ctx context.Context, now time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM scanner.admin_sessions WHERE expires_at <= $1`, now)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

type auditEntry struct {
	Actor      string
	Event      string
	Method     string
	Path       string
	Status     int
	RemoteAddr string
	UserAgent  string
	Detail     string
}

func (s *authStore) insertAudit(ctx context.Context, id string, entry auditEntry, at time.Time) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO scanner.auth_audit_logs
		 (id, actor, event, method, path, status, remote_addr, user_agent, detail, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		id, entry.Actor, entry.Event, entry.Method, entry.Path, entry.Status,
		entry.RemoteAddr, entry.UserAgent, entry.Detail, at)
	return err
}

func (s *authStore) deleteAuditBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM scanner.auth_audit_logs WHERE created_at < $1`, cutoff)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
