package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ArchiveEvent 是归档 NDJSON 的一行，包含重建哈希链所需字段。
type ArchiveEvent struct {
	Seq          int64           `json:"seq"`
	ID           string          `json:"id"`
	OccurredAt   time.Time       `json:"occurred_at"`
	Actor        string          `json:"actor"`
	Action       string          `json:"action"`
	ResourceType string          `json:"resource_type"`
	ResourceID   string          `json:"resource_id"`
	AuthzID      string          `json:"authz_id,omitempty"`
	ClientIP     string          `json:"client_ip,omitempty"`
	Detail       json.RawMessage `json:"detail"`
	Payload      string          `json:"payload_hex"`
	PrevHash     string          `json:"prev_hash_hex"`
	Hash         string          `json:"hash_hex"`
}

// ArchiveReport 是一次归档的结果摘要。
type ArchiveReport struct {
	File      string
	SHA256    string
	Events    int64
	FromSeq   int64
	ToSeq     int64
	AnchorSeq int64
}

// Archive 导出 before 之前的审计事件为 NDJSON，并写入区间末端锚点。
// 只导出非 legacy 事件；不删除任何数据，保留期清理需运维核对锚点后执行。
func Archive(ctx context.Context, pool *pgxpool.Pool, before time.Time, outDir string) (ArchiveReport, error) {
	if pool == nil {
		return ArchiveReport{}, errors.New("审计归档需要数据库连接")
	}
	if before.IsZero() {
		return ArchiveReport{}, errors.New("归档时间点不能为空")
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return ArchiveReport{}, fmt.Errorf("创建归档目录失败: %w", err)
	}
	filename := "audit-" + time.Now().UTC().Format("20060102T150405.000000000Z") + ".ndjson"
	path := filepath.Join(outDir, filename)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return ArchiveReport{}, fmt.Errorf("创建归档文件失败: %w", err)
	}
	digest := sha256.New()
	buffered := bufio.NewWriter(io.MultiWriter(file, digest))
	report := ArchiveReport{File: path}

	var lastHash []byte
	writeErr := func() error {
		rows, err := pool.Query(ctx, `
			SELECT seq, id::text, occurred_at, actor, action, resource_type, resource_id,
			       COALESCE(authz_id::text, ''), COALESCE(host(client_ip), ''),
			       COALESCE(detail, '{}'::jsonb), payload, prev_hash, hash
			FROM shared.audit_events
			WHERE legacy = false AND occurred_at < $1
			ORDER BY seq`, before)
		if err != nil {
			return fmt.Errorf("查询审计事件失败: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			item := ArchiveEvent{}
			var detail, payload, prevHash, hash []byte
			if err := rows.Scan(&item.Seq, &item.ID, &item.OccurredAt, &item.Actor, &item.Action,
				&item.ResourceType, &item.ResourceID, &item.AuthzID, &item.ClientIP,
				&detail, &payload, &prevHash, &hash); err != nil {
				return fmt.Errorf("读取审计事件失败: %w", err)
			}
			item.Detail = json.RawMessage(detail)
			item.Payload = hex.EncodeToString(payload)
			item.PrevHash = hex.EncodeToString(prevHash)
			item.Hash = hex.EncodeToString(hash)
			line, err := json.Marshal(item)
			if err != nil {
				return fmt.Errorf("序列化审计事件失败: %w", err)
			}
			if _, err := buffered.Write(append(line, '\n')); err != nil {
				return fmt.Errorf("写入归档文件失败: %w", err)
			}
			if report.Events == 0 {
				report.FromSeq = item.Seq
			}
			report.ToSeq = item.Seq
			report.Events++
			lastHash = hash
		}
		return rows.Err()
	}()
	flushErr := buffered.Flush()
	closeErr := file.Close()
	if writeErr != nil {
		return report, writeErr
	}
	if flushErr != nil {
		return report, fmt.Errorf("刷出归档文件失败: %w", flushErr)
	}
	if closeErr != nil {
		return report, fmt.Errorf("关闭归档文件失败: %w", closeErr)
	}
	report.SHA256 = hex.EncodeToString(digest.Sum(nil))
	if err := os.WriteFile(path+".sha256",
		[]byte(report.SHA256+"  "+filename+"\n"), 0o600); err != nil {
		return report, fmt.Errorf("写入归档校验文件失败: %w", err)
	}
	if report.Events == 0 {
		return report, nil
	}

	report.AnchorSeq = report.ToSeq
	var existing []byte
	err = pool.QueryRow(ctx,
		`SELECT hash FROM shared.audit_anchors WHERE seq = $1`, report.ToSeq).Scan(&existing)
	switch {
	case err == nil && !bytes.Equal(existing, lastHash):
		return report, fmt.Errorf("锚点哈希不一致：seq %d 已存在不同锚点", report.ToSeq)
	case errors.Is(err, pgx.ErrNoRows):
		reason := fmt.Sprintf("archive %s (%d events)", filename, report.Events)
		if _, err := pool.Exec(ctx,
			`INSERT INTO shared.audit_anchors (seq, hash, reason) VALUES ($1, $2, $3)`,
			report.ToSeq, lastHash, reason); err != nil {
			return report, fmt.Errorf("写入审计锚点失败: %w", err)
		}
	case err != nil:
		return report, fmt.Errorf("读取审计锚点失败: %w", err)
	}
	return report, nil
}
