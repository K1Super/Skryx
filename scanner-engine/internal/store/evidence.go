package store

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"skryx/scanner/models"
)

// CreateEvidenceBlob 写入内容寻址的证据正文；相同内容已存在时返回 false。
func (s *Store) CreateEvidenceBlob(ctx context.Context, blob *models.EvidenceBlob) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`INSERT INTO scanner.evidence_blobs (sha256, media_type, size_bytes, storage_path)
		 VALUES ($1, $2, $3, $4)
		 ON CONFLICT (sha256) DO NOTHING`,
		blob.SHA256, blob.MediaType, blob.SizeBytes, blob.StoragePath)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// GetEvidenceBlob 按 SHA-256 读取证据正文元数据。
func (s *Store) GetEvidenceBlob(ctx context.Context, sha []byte) (*models.EvidenceBlob, error) {
	blob := &models.EvidenceBlob{}
	err := s.pool.QueryRow(ctx,
		`SELECT sha256, media_type, size_bytes, storage_path, created_at
		 FROM scanner.evidence_blobs WHERE sha256 = $1`, sha).
		Scan(&blob.SHA256, &blob.MediaType, &blob.SizeBytes, &blob.StoragePath, &blob.CreatedAt)
	if err != nil {
		return nil, err
	}
	blob.SHA256Hex = hex.EncodeToString(blob.SHA256)
	return blob, nil
}

// CreateEvidenceRef 增加一条证据引用。
func (s *Store) CreateEvidenceRef(ctx context.Context, ref *models.EvidenceRef) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO scanner.evidence_refs (id, blob_sha, owner_type, owner_id, retention_until, pinned)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		ref.ID, ref.BlobSHA, ref.OwnerType, ref.OwnerID, nullableTime(ref.RetentionUntil), ref.Pinned)
	return err
}

// nullableTime 把零值时间转换为 SQL NULL，避免写入 0001-01-01。
func nullableTime(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value
}

// GetEvidenceRef 读取引用及其正文元数据。
func (s *Store) GetEvidenceRef(ctx context.Context, id string) (*models.EvidenceRef, error) {
	ref := &models.EvidenceRef{}
	var retention pgtype.Timestamptz
	err := s.pool.QueryRow(ctx,
		`SELECT r.id, r.blob_sha, r.owner_type, r.owner_id, r.retention_until, r.pinned, r.created_at,
		        b.media_type, b.size_bytes
		 FROM scanner.evidence_refs r
		 JOIN scanner.evidence_blobs b ON b.sha256 = r.blob_sha
		 WHERE r.id = $1`, id).
		Scan(&ref.ID, &ref.BlobSHA, &ref.OwnerType, &ref.OwnerID, &retention, &ref.Pinned, &ref.CreatedAt,
			&ref.MediaType, &ref.SizeBytes)
	if err != nil {
		return nil, err
	}
	if retention.Valid {
		ref.RetentionUntil = retention.Time
	}
	ref.BlobSHAHex = hex.EncodeToString(ref.BlobSHA)
	return ref, nil
}

// ListEvidenceRefsByOwner 列出资源关联的全部证据引用。
func (s *Store) ListEvidenceRefsByOwner(ctx context.Context, ownerType, ownerID string) ([]*models.EvidenceRef, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT r.id, r.blob_sha, r.owner_type, r.owner_id, r.retention_until, r.pinned, r.created_at,
		        b.media_type, b.size_bytes
		 FROM scanner.evidence_refs r
		 JOIN scanner.evidence_blobs b ON b.sha256 = r.blob_sha
		 WHERE r.owner_type = $1 AND r.owner_id = $2
		 ORDER BY r.created_at ASC`, ownerType, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	refs := make([]*models.EvidenceRef, 0)
	for rows.Next() {
		ref := &models.EvidenceRef{}
		var retention pgtype.Timestamptz
		if err := rows.Scan(&ref.ID, &ref.BlobSHA, &ref.OwnerType, &ref.OwnerID, &retention, &ref.Pinned,
			&ref.CreatedAt, &ref.MediaType, &ref.SizeBytes); err != nil {
			return nil, err
		}
		if retention.Valid {
			ref.RetentionUntil = retention.Time
		}
		ref.BlobSHAHex = hex.EncodeToString(ref.BlobSHA)
		refs = append(refs, ref)
	}
	return refs, rows.Err()
}

// DeleteEvidenceRef 删除引用并返回其正文 SHA-256。
func (s *Store) DeleteEvidenceRef(ctx context.Context, id string) ([]byte, error) {
	var sha []byte
	err := s.pool.QueryRow(ctx,
		`DELETE FROM scanner.evidence_refs WHERE id = $1 RETURNING blob_sha`, id).Scan(&sha)
	if err != nil {
		return nil, err
	}
	return sha, nil
}

// DeleteEvidenceBlobIfUnreferenced 在引用归零时删除正文记录并返回存储路径。
// 仍被引用时返回 pgx.ErrNoRows，调用方无需视为错误。
func (s *Store) DeleteEvidenceBlobIfUnreferenced(ctx context.Context, sha []byte) (string, error) {
	var path string
	err := s.pool.QueryRow(ctx,
		`DELETE FROM scanner.evidence_blobs b
		 WHERE b.sha256 = $1
		   AND NOT EXISTS (SELECT 1 FROM scanner.evidence_refs r WHERE r.blob_sha = $1)
		 RETURNING b.storage_path`, sha).Scan(&path)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", pgx.ErrNoRows
		}
		return "", err
	}
	return path, nil
}

// PinEvidenceRefsByOwner 把资源关联的证据标记为 pinned，报告生成后调用。
func (s *Store) PinEvidenceRefsByOwner(ctx context.Context, ownerType, ownerID string, pinned bool) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE scanner.evidence_refs SET pinned = $3 WHERE owner_type = $1 AND owner_id = $2`,
		ownerType, ownerID, pinned)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
