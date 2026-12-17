// Package audit 维护控制面操作的哈希链审计。
// 审计只覆盖控制面动作与高危利用，不记录每次 WAF 请求。
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Event 是一条审计事件。字段顺序即规范化 JSON 的字段顺序，禁止随意调整。
type Event struct {
	Actor        string          `json:"actor"`
	Action       string          `json:"action"`
	ResourceType string          `json:"resource_type"`
	ResourceID   string          `json:"resource_id"`
	AuthzID      string          `json:"authz_id,omitempty"`
	ClientIP     string          `json:"client_ip,omitempty"`
	Detail       json.RawMessage `json:"detail,omitempty"`
	OccurredAt   time.Time       `json:"occurred_at"`
}

// Report 是一次链校验的摘要。
type Report struct {
	Events  int64
	LastSeq int64
	Anchors int64
	FirstAt time.Time
	LastAt  time.Time
}

// Writer 串行写入审计链。并发写者由数据库咨询锁串行化。
type Writer struct {
	pool *pgxpool.Pool
}

func New(pool *pgxpool.Pool) *Writer {
	return &Writer{pool: pool}
}

// 审计链写入锁编号，保证同一时刻只有一个写者在计算前序哈希。
const auditLockKey int64 = 731926502

// Append 在独立事务内追加一条审计事件。
func (w *Writer) Append(ctx context.Context, event Event) error {
	if w == nil || w.pool == nil {
		return errors.New("审计写入器未初始化")
	}
	if strings.TrimSpace(event.Action) == "" {
		return errors.New("审计动作不能为空")
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now()
	}
	event.OccurredAt = event.OccurredAt.UTC().Truncate(time.Microsecond)
	if len(event.Detail) == 0 {
		event.Detail = json.RawMessage(`{}`)
	}
	if !json.Valid(event.Detail) {
		return errors.New("审计详情不是合法 JSON")
	}
	if event.AuthzID != "" {
		if _, err := uuid.Parse(event.AuthzID); err != nil {
			return fmt.Errorf("审计授权 ID 不合法: %w", err)
		}
	}

	payload, err := canonicalPayload(event)
	if err != nil {
		return err
	}

	tx, err := w.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开启审计事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, auditLockKey); err != nil {
		return fmt.Errorf("获取审计写锁失败: %w", err)
	}

	prev := make([]byte, sha256.Size)
	err = tx.QueryRow(ctx,
		`SELECT hash FROM shared.audit_events WHERE legacy = false ORDER BY seq DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("读取审计链尾失败: %w", err)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		prev = make([]byte, sha256.Size)
	}
	hash := chainHash(prev, payload)

	var authz any
	if event.AuthzID != "" {
		authz = event.AuthzID
	}
	var clientIP any
	if strings.TrimSpace(event.ClientIP) != "" {
		clientIP = strings.TrimSpace(event.ClientIP)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO shared.audit_events
			(id, occurred_at, actor, action, resource_type, resource_id, authz_id, client_ip, detail, payload, prev_hash, hash)
		VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, '')::uuid, NULLIF($8, '')::inet, $9::jsonb, $10, $11, $12)`,
		uuid.NewString(), event.OccurredAt, event.Actor, event.Action,
		event.ResourceType, event.ResourceID, authz, clientIP, event.Detail, payload, prev, hash); err != nil {
		return fmt.Errorf("写入审计事件失败: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交审计事件失败: %w", err)
	}
	return nil
}

// Verify 校验完整审计链与锚点，不修改任何数据。
func Verify(ctx context.Context, pool *pgxpool.Pool) (Report, error) {
	var report Report

	rows, err := pool.Query(ctx, `
		SELECT seq, occurred_at, actor, action, resource_type, resource_id,
		       COALESCE(authz_id::text, ''), COALESCE(host(client_ip), ''),
		       COALESCE(detail, '{}'::jsonb), payload, prev_hash, hash
		FROM shared.audit_events
		WHERE legacy = false
		ORDER BY seq`)
	if err != nil {
		return report, fmt.Errorf("读取审计链失败: %w", err)
	}
	defer rows.Close()

	prev := make([]byte, sha256.Size)
	for rows.Next() {
		var (
			seq          int64
			occurredAt   time.Time
			actor        string
			action       string
			resourceType string
			resourceID   string
			authzID      string
			clientIP     string
			detail       []byte
			payload      []byte
			prevHash     []byte
			hash         []byte
		)
		if err := rows.Scan(&seq, &occurredAt, &actor, &action, &resourceType, &resourceID,
			&authzID, &clientIP, &detail, &payload, &prevHash, &hash); err != nil {
			return report, fmt.Errorf("读取审计事件失败: %w", err)
		}
		if !bytesEqual(prevHash, prev) {
			return report, fmt.Errorf("审计链在第 %d 条断开：prev_hash 与上一条不匹配", seq)
		}

		expected := chainHash(prevHash, payload)
		if !bytesEqual(expected, hash) {
			return report, fmt.Errorf("审计链在第 %d 条校验失败：内容哈希不匹配", seq)
		}

		var payloadEvent Event
		if err := json.Unmarshal(payload, &payloadEvent); err != nil {
			return report, fmt.Errorf("审计事件 %d 的 payload 无法解析: %w", seq, err)
		}
		if payloadEvent.Actor != actor || payloadEvent.Action != action ||
			payloadEvent.ResourceType != resourceType || payloadEvent.ResourceID != resourceID ||
			payloadEvent.AuthzID != authzID || payloadEvent.ClientIP != clientIP ||
			!payloadEvent.OccurredAt.UTC().Equal(occurredAt.UTC()) ||
			!sameJSON(payloadEvent.Detail, detail) {
			return report, fmt.Errorf("审计链在第 %d 条校验失败：payload 与索引字段不一致", seq)
		}

		prev = hash
		report.Events++
		report.LastSeq = seq
		if report.FirstAt.IsZero() {
			report.FirstAt = occurredAt
		}
		report.LastAt = occurredAt
	}
	if err := rows.Err(); err != nil {
		return report, fmt.Errorf("遍历审计链失败: %w", err)
	}
	report.Anchors, err = verifyAnchors(ctx, pool)
	if err != nil {
		return report, err
	}
	return report, nil
}

func verifyAnchors(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	rows, err := pool.Query(ctx, `
		SELECT a.seq
		FROM shared.audit_anchors a
		JOIN shared.audit_events e ON e.seq = a.seq
		WHERE a.hash = e.hash`)
	if err != nil {
		return 0, fmt.Errorf("校验审计锚点失败: %w", err)
	}
	defer rows.Close()
	var valid int64
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			return 0, err
		}
		valid++
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	var total int64
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM shared.audit_anchors`).Scan(&total); err != nil {
		return 0, fmt.Errorf("统计审计锚点失败: %w", err)
	}
	if total != valid {
		return 0, fmt.Errorf("审计锚点校验失败：%d 个锚点中有 %d 个不匹配", total, total-valid)
	}
	return valid, nil
}

func canonicalPayload(event Event) ([]byte, error) {
	event.OccurredAt = event.OccurredAt.UTC().Truncate(time.Microsecond)
	if len(event.Detail) == 0 {
		event.Detail = json.RawMessage(`{}`)
	}
	return json.Marshal(event)
}

func chainHash(prev, payload []byte) []byte {
	sum := sha256.New()
	_, _ = sum.Write(prev)
	_, _ = sum.Write(payload)
	return sum.Sum(nil)
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// sameJSON 比较两个 JSON 文档的语义，忽略 jsonb 归一化带来的空白与键序差异。
func sameJSON(a, b []byte) bool {
	var left, right interface{}
	if err := json.Unmarshal(a, &left); err != nil {
		return false
	}
	if err := json.Unmarshal(b, &right); err != nil {
		return false
	}
	return reflect.DeepEqual(left, right)
}
