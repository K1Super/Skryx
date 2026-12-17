package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"skryx/scanner/models"
)

const shieldPolicyColumns = `id::text, name, paranoia_level, inbound_threshold, outbound_threshold,
	request_body_limit, response_body_limit, rate_limit_per_second, response_check,
	rule_exclusions, version, created_at, updated_at`

const shieldSiteColumns = `s.id::text, s.name, s.upstream_url, s.tls_mode, s.policy_id::text,
	s.mode, s.fail_mode, s.enabled, s.version, s.created_at, s.updated_at,
	p.id::text, p.name, p.paranoia_level, p.inbound_threshold, p.outbound_threshold,
	p.request_body_limit, p.response_body_limit, p.rate_limit_per_second, p.response_check,
	p.rule_exclusions, p.version, p.created_at, p.updated_at`

// EnsureDefaultShieldPolicy 创建默认策略（若不存在）并返回当前值。
// shield.policies 上有 NOTIFY RULE，不能使用 ON CONFLICT，改用条件插入。
func (s *Store) EnsureDefaultShieldPolicy(ctx context.Context, id string) (*models.ShieldPolicy, error) {
	if _, err := s.pool.Exec(ctx,
		`INSERT INTO shield.policies (id, name)
		 SELECT $1, 'default'
		 WHERE NOT EXISTS (SELECT 1 FROM shield.policies WHERE name = 'default')`, id); err != nil {
		return nil, err
	}
	return s.GetDefaultShieldPolicy(ctx)
}

// GetDefaultShieldPolicy 读取默认防护策略。
func (s *Store) GetDefaultShieldPolicy(ctx context.Context) (*models.ShieldPolicy, error) {
	return scanShieldPolicy(s.pool.QueryRow(ctx,
		`SELECT `+shieldPolicyColumns+` FROM shield.policies WHERE name = 'default'`))
}

// GetShieldPolicy 按 ID 读取策略。
func (s *Store) GetShieldPolicy(ctx context.Context, id string) (*models.ShieldPolicy, error) {
	return scanShieldPolicy(s.pool.QueryRow(ctx,
		`SELECT `+shieldPolicyColumns+` FROM shield.policies WHERE id = $1`, id))
}

// ListShieldPolicies 列出全部策略。
func (s *Store) ListShieldPolicies(ctx context.Context) ([]*models.ShieldPolicy, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+shieldPolicyColumns+` FROM shield.policies ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]*models.ShieldPolicy, 0)
	for rows.Next() {
		item, err := scanShieldPolicy(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// CreateShieldPolicy 创建一条策略。
func (s *Store) CreateShieldPolicy(ctx context.Context, policy *models.ShieldPolicy) error {
	exclusions, err := json.Marshal(policy.RuleExclusions)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO shield.policies
			(id, name, paranoia_level, inbound_threshold, outbound_threshold,
			 request_body_limit, response_body_limit, rate_limit_per_second, response_check,
			 rule_exclusions, version)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,1)`,
		policy.ID, policy.Name, policy.ParanoiaLevel, policy.InboundThreshold, policy.OutboundThreshold,
		policy.RequestBodyLimit, policy.ResponseBodyLimit, policy.RateLimitPerSecond, policy.ResponseCheck,
		exclusions)
	return err
}

// CreateShieldSite 在同一事务内写入站点与其域名。
func (s *Store) CreateShieldSite(ctx context.Context, site *models.ShieldSite) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx,
		`INSERT INTO shield.sites
			(id, name, upstream_url, tls_mode, policy_id, mode, fail_mode, enabled, version)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,1)`,
		site.ID, site.Name, site.UpstreamURL, site.TLSMode, site.PolicyID,
		site.Mode, site.FailMode, site.Enabled); err != nil {
		return err
	}
	for index := range site.Hostnames {
		hostname := &site.Hostnames[index]
		if _, err := tx.Exec(ctx,
			`INSERT INTO shield.site_hostnames (hostname, site_id, verification_token)
			 VALUES ($1,$2,$3)`, hostname.Hostname, site.ID, hostname.VerificationToken); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// GetShieldSite 读取站点、策略与域名。
func (s *Store) GetShieldSite(ctx context.Context, id string) (*models.ShieldSite, error) {
	site, err := scanShieldSite(s.pool.QueryRow(ctx,
		`SELECT `+shieldSiteColumns+`
		 FROM shield.sites s JOIN shield.policies p ON p.id = s.policy_id
		 WHERE s.id = $1`, id))
	if err != nil {
		return nil, err
	}
	hostnames, err := s.ListShieldHostnames(ctx, id)
	if err != nil {
		return nil, err
	}
	site.Hostnames = hostnames
	return site, nil
}

// ListShieldSites 分页列出站点。
func (s *Store) ListShieldSites(ctx context.Context, limit, offset int) ([]*models.ShieldSite, int, error) {
	if limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM shield.sites`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.pool.Query(ctx,
		`SELECT `+shieldSiteColumns+`
		 FROM shield.sites s JOIN shield.policies p ON p.id = s.policy_id
		 ORDER BY s.created_at DESC, s.id DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	sites := make([]*models.ShieldSite, 0, limit)
	ids := make([]string, 0, limit)
	for rows.Next() {
		site, err := scanShieldSite(rows)
		if err != nil {
			return nil, 0, err
		}
		site.Hostnames = []models.ShieldHostname{}
		sites = append(sites, site)
		ids = append(ids, site.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	rows.Close()
	if len(ids) == 0 {
		return sites, total, nil
	}

	hostRows, err := s.pool.Query(ctx,
		`SELECT hostname, site_id::text, verification_token, verified_at, last_checked_at, last_error, created_at
		 FROM shield.site_hostnames WHERE site_id = ANY($1::uuid[])
		 ORDER BY hostname ASC`, ids)
	if err != nil {
		return nil, 0, err
	}
	defer hostRows.Close()

	bySite := make(map[string][]models.ShieldHostname, len(ids))
	for hostRows.Next() {
		hostname, err := scanShieldHostname(hostRows)
		if err != nil {
			return nil, 0, err
		}
		bySite[hostname.SiteID] = append(bySite[hostname.SiteID], *hostname)
	}
	if err := hostRows.Err(); err != nil {
		return nil, 0, err
	}
	for _, site := range sites {
		if items, ok := bySite[site.ID]; ok {
			site.Hostnames = items
		}
	}
	return sites, total, nil
}

// UpdateShieldSite 更新站点并同步域名，版本号递增。
func (s *Store) UpdateShieldSite(ctx context.Context, site *models.ShieldSite) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var version int64
	if err := tx.QueryRow(ctx,
		`SELECT version FROM shield.sites WHERE id = $1 FOR UPDATE`, site.ID).Scan(&version); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx,
		`UPDATE shield.sites
		 SET name=$2, upstream_url=$3, tls_mode=$4, policy_id=$5, mode=$6, fail_mode=$7,
		     enabled=$8, version=version+1, updated_at=now()
		 WHERE id=$1 RETURNING version`,
		site.ID, site.Name, site.UpstreamURL, site.TLSMode, site.PolicyID,
		site.Mode, site.FailMode, site.Enabled).Scan(&site.Version); err != nil {
		return err
	}

	hostnames := make([]string, 0, len(site.Hostnames))
	for _, hostname := range site.Hostnames {
		hostnames = append(hostnames, hostname.Hostname)
	}
	if _, err := tx.Exec(ctx,
		`DELETE FROM shield.site_hostnames WHERE site_id = $1 AND hostname <> ALL($2::text[])`,
		site.ID, hostnames); err != nil {
		return err
	}
	for index := range site.Hostnames {
		hostname := &site.Hostnames[index]
		tag, err := tx.Exec(ctx,
			`UPDATE shield.site_hostnames SET site_id = $2 WHERE hostname = $1`,
			hostname.Hostname, site.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() > 0 {
			continue
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO shield.site_hostnames (hostname, site_id, verification_token)
			 VALUES ($1,$2,$3)`, hostname.Hostname, site.ID, hostname.VerificationToken); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// DeleteShieldSite 删除站点，域名随外键级联删除。
func (s *Store) DeleteShieldSite(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM shield.sites WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// ListShieldHostnames 返回站点域名。
func (s *Store) ListShieldHostnames(ctx context.Context, siteID string) ([]models.ShieldHostname, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT hostname, site_id::text, verification_token, verified_at, last_checked_at, last_error, created_at
		 FROM shield.site_hostnames WHERE site_id = $1 ORDER BY hostname ASC`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]models.ShieldHostname, 0)
	for rows.Next() {
		hostname, err := scanShieldHostname(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, *hostname)
	}
	return items, rows.Err()
}

// GetShieldHostname 按域名读取归属信息。
func (s *Store) GetShieldHostname(ctx context.Context, hostname string) (*models.ShieldHostname, error) {
	return scanShieldHostname(s.pool.QueryRow(ctx,
		`SELECT hostname, site_id::text, verification_token, verified_at, last_checked_at, last_error, created_at
		 FROM shield.site_hostnames WHERE hostname = $1`, hostname))
}

// ShieldHostnamesInUse 返回已归属其他站点的域名，供更新前校验。
func (s *Store) ShieldHostnamesInUse(ctx context.Context, hostnames []string, excludeSiteID string) ([]string, error) {
	if len(hostnames) == 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx,
		`SELECT hostname FROM shield.site_hostnames
		 WHERE hostname = ANY($1::text[]) AND site_id <> COALESCE(NULLIF($2, '')::uuid, '00000000-0000-0000-0000-000000000000'::uuid)`,
		hostnames, excludeSiteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]string, 0)
	for rows.Next() {
		var hostname string
		if err := rows.Scan(&hostname); err != nil {
			return nil, err
		}
		items = append(items, hostname)
	}
	return items, rows.Err()
}

// MarkShieldHostnameChecked 写入验证结果；失败时保留既有 verified_at。
func (s *Store) MarkShieldHostnameChecked(ctx context.Context, hostname string, verified bool, errMsg string) (*models.ShieldHostname, error) {
	return scanShieldHostname(s.pool.QueryRow(ctx,
		`UPDATE shield.site_hostnames
		 SET verified_at = CASE WHEN $2 THEN now() ELSE verified_at END,
		     last_checked_at = now(), last_error = $3
		 WHERE hostname = $1
		 RETURNING hostname, site_id::text, verification_token, verified_at, last_checked_at, last_error, created_at`,
		hostname, verified, errMsg))
}

// ListShieldRoutes 返回数据面路由快照：仅启用站点与已验证域名。
func (s *Store) ListShieldRoutes(ctx context.Context) ([]*models.ShieldRoute, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT s.id::text, s.name, h.hostname, s.upstream_url, s.tls_mode, s.mode, s.fail_mode,
		        p.id::text, p.paranoia_level, p.inbound_threshold, p.outbound_threshold,
		        p.request_body_limit, p.response_body_limit, p.response_check, p.rule_exclusions,
		        p.rate_limit_per_second, p.version
		 FROM shield.sites s
		 JOIN shield.policies p ON p.id = s.policy_id
		 JOIN shield.site_hostnames h ON h.site_id = s.id
		 WHERE s.enabled = true AND h.verified_at IS NOT NULL
		 ORDER BY h.hostname ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	routes := make([]*models.ShieldRoute, 0)
	for rows.Next() {
		route := &models.ShieldRoute{}
		var exclusions []byte
		if err := rows.Scan(&route.SiteID, &route.SiteName, &route.Hostname, &route.UpstreamURL,
			&route.TLSMode, &route.Mode, &route.FailMode, &route.PolicyID, &route.ParanoiaLevel,
			&route.InboundThreshold, &route.OutboundThreshold, &route.RequestBodyLimit,
			&route.ResponseBodyLimit, &route.ResponseCheck, &exclusions,
			&route.RateLimitPerSecond, &route.PolicyVersion); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(exclusions, &route.RuleExclusions)
		routes = append(routes, route)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.AttachProposalPatches(ctx, routes); err != nil {
		return nil, err
	}
	return routes, nil
}

// InsertShieldEvents 批量写入防护事件。
func (s *Store) InsertShieldEvents(ctx context.Context, events []*models.ShieldEvent) error {
	if len(events) == 0 {
		return nil
	}
	batch := &pgx.Batch{}
	for _, event := range events {
		rules, err := json.Marshal(event.Rules)
		if err != nil {
			return err
		}
		detail, err := json.Marshal(event.Detail)
		if err != nil {
			return err
		}
		occurredAt := event.OccurredAt
		if occurredAt.IsZero() {
			occurredAt = time.Now()
		}
		cwe := event.CWE
		if cwe == nil {
			cwe = []string{}
		}
		var clientIP any
		if event.ClientIP != "" {
			clientIP = event.ClientIP
		}
		batch.Queue(
			`INSERT INTO shield.events
				(id, occurred_at, site_id, request_id, client_ip, method, path, action,
				 inbound_score, outbound_score, rules, cwe, duration_ms, request_bytes,
				 response_bytes, fingerprint, sampled, sample_rate, detail)
			 VALUES ($1,$2,$3,$4,$5::inet,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
			 ON CONFLICT (occurred_at, id) DO NOTHING`,
			event.ID, occurredAt, event.SiteID, event.RequestID, clientIP, event.Method, event.Path,
			event.Action, event.InboundScore, event.OutboundScore, rules, cwe, event.DurationMs,
			event.RequestBytes, event.ResponseBytes, event.Fingerprint, event.Sampled, event.SampleRate,
			detail)
	}
	results := s.pool.SendBatch(ctx, batch)
	defer results.Close()
	for range events {
		if _, err := results.Exec(); err != nil {
			return err
		}
	}
	return nil
}

// ShieldEventFilter 是事件游标查询条件。
type ShieldEventFilter struct {
	SiteID   string
	Action   string
	Before   time.Time
	BeforeID string
	Limit    int
}

// ListShieldEvents 按 (occurred_at, id) 倒序游标查询事件。
func (s *Store) ListShieldEvents(ctx context.Context, filter ShieldEventFilter) ([]*models.ShieldEvent, error) {
	if filter.Limit < 1 {
		filter.Limit = 20
	}
	if filter.Limit > 200 {
		filter.Limit = 200
	}
	where := make([]string, 0, 3)
	args := make([]any, 0, 4)
	if filter.SiteID != "" {
		args = append(args, filter.SiteID)
		where = append(where, fmt.Sprintf("site_id = $%d", len(args)))
	}
	if filter.Action != "" {
		args = append(args, filter.Action)
		where = append(where, fmt.Sprintf("action = $%d", len(args)))
	}
	if !filter.Before.IsZero() && filter.BeforeID != "" {
		args = append(args, filter.Before, filter.BeforeID)
		where = append(where,
			fmt.Sprintf(`(occurred_at, id) < ($%d, $%d::uuid)`, len(args)-1, len(args)))
	}
	clause := ""
	if len(where) > 0 {
		clause = " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, filter.Limit)
	rows, err := s.pool.Query(ctx,
		`SELECT id::text, occurred_at, site_id::text, request_id, COALESCE(host(client_ip), ''), method, path,
		        action, inbound_score, outbound_score, rules, cwe, duration_ms, request_bytes,
		        response_bytes, fingerprint, sampled, sample_rate, detail, created_at
		 FROM shield.events`+clause+fmt.Sprintf(` ORDER BY occurred_at DESC, id DESC LIMIT $%d`, len(args)),
		args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]*models.ShieldEvent, 0, filter.Limit)
	for rows.Next() {
		event, err := scanShieldEvent(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, event)
	}
	return items, rows.Err()
}

func scanShieldPolicy(row rowScanner) (*models.ShieldPolicy, error) {
	policy := &models.ShieldPolicy{}
	var exclusions []byte
	if err := row.Scan(&policy.ID, &policy.Name, &policy.ParanoiaLevel, &policy.InboundThreshold,
		&policy.OutboundThreshold, &policy.RequestBodyLimit, &policy.ResponseBodyLimit,
		&policy.RateLimitPerSecond, &policy.ResponseCheck, &exclusions, &policy.Version,
		&policy.CreatedAt, &policy.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(exclusions, &policy.RuleExclusions)
	if policy.RuleExclusions == nil {
		policy.RuleExclusions = []string{}
	}
	return policy, nil
}

func scanShieldSite(row rowScanner) (*models.ShieldSite, error) {
	site := &models.ShieldSite{Policy: &models.ShieldPolicy{}}
	policy := site.Policy
	var exclusions []byte
	if err := row.Scan(&site.ID, &site.Name, &site.UpstreamURL, &site.TLSMode, &site.PolicyID,
		&site.Mode, &site.FailMode, &site.Enabled, &site.Version, &site.CreatedAt, &site.UpdatedAt,
		&policy.ID, &policy.Name, &policy.ParanoiaLevel, &policy.InboundThreshold,
		&policy.OutboundThreshold, &policy.RequestBodyLimit, &policy.ResponseBodyLimit,
		&policy.RateLimitPerSecond, &policy.ResponseCheck, &exclusions, &policy.Version,
		&policy.CreatedAt, &policy.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(exclusions, &policy.RuleExclusions)
	if policy.RuleExclusions == nil {
		policy.RuleExclusions = []string{}
	}
	return site, nil
}

func scanShieldHostname(row rowScanner) (*models.ShieldHostname, error) {
	hostname := &models.ShieldHostname{}
	var verifiedAt, checkedAt pgtype.Timestamptz
	if err := row.Scan(&hostname.Hostname, &hostname.SiteID, &hostname.VerificationToken,
		&verifiedAt, &checkedAt, &hostname.LastError, &hostname.CreatedAt); err != nil {
		return nil, err
	}
	if verifiedAt.Valid {
		hostname.VerifiedAt = verifiedAt.Time
	}
	if checkedAt.Valid {
		hostname.LastCheckedAt = checkedAt.Time
	}
	return hostname, nil
}

func scanShieldEvent(row rowScanner) (*models.ShieldEvent, error) {
	event := &models.ShieldEvent{}
	var rules, detail []byte
	if err := row.Scan(&event.ID, &event.OccurredAt, &event.SiteID, &event.RequestID, &event.ClientIP,
		&event.Method, &event.Path, &event.Action, &event.InboundScore, &event.OutboundScore,
		&rules, &event.CWE, &event.DurationMs, &event.RequestBytes, &event.ResponseBytes,
		&event.Fingerprint, &event.Sampled, &event.SampleRate, &detail, &event.CreatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(rules, &event.Rules)
	_ = json.Unmarshal(detail, &event.Detail)
	if event.Rules == nil {
		event.Rules = []models.ShieldRuleHit{}
	}
	return event, nil
}
