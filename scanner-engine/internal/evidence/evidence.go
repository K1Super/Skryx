// Package evidence 实现内容寻址的证据存储：正文按 SHA-256 去重，引用计数决定清理。
// 没有引用归零前不得删除正文；pinned 引用在报告删除前保持不可删。
package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"skryx/scanner/models"
)

var (
	ErrInvalidArgument      = errors.New("证据参数不合法")
	ErrUnsupportedMediaType = errors.New("证据媒体类型不受支持")
	ErrTooLarge             = errors.New("证据正文超过大小上限")
	ErrRefNotFound          = errors.New("证据引用不存在")
	ErrBlobNotFound         = errors.New("证据正文不存在")
	ErrPinned               = errors.New("证据被固定引用，禁止删除")
	ErrIntegrity            = errors.New("证据内容哈希校验失败")
)

// Repository 是证据链所需的持久化能力。
type Repository interface {
	CreateEvidenceBlob(ctx context.Context, blob *models.EvidenceBlob) (bool, error)
	GetEvidenceBlob(ctx context.Context, sha []byte) (*models.EvidenceBlob, error)
	CreateEvidenceRef(ctx context.Context, ref *models.EvidenceRef) error
	GetEvidenceRef(ctx context.Context, id string) (*models.EvidenceRef, error)
	ListEvidenceRefsByOwner(ctx context.Context, ownerType, ownerID string) ([]*models.EvidenceRef, error)
	DeleteEvidenceRef(ctx context.Context, id string) ([]byte, error)
	DeleteEvidenceBlobIfUnreferenced(ctx context.Context, sha []byte) (string, error)
	PinEvidenceRefsByOwner(ctx context.Context, ownerType, ownerID string, pinned bool) (int64, error)
}

// Config 控制证据根目录、单条上限与默认保留期。
type Config struct {
	Root      string
	MaxBytes  int64
	Retention time.Duration
	Now       func() time.Time
}

// Service 写入与读取证据正文，并把引用挂到具体资源。
type Service struct {
	repo      Repository
	root      string
	maxBytes  int64
	retention time.Duration
	now       func() time.Time
}

const defaultMaxBytes = 8 << 20

var allowedOwnerTypes = map[string]struct{}{
	"finding":      {},
	"verification": {},
	"exploit_run":  {},
	"report":       {},
	"flow":         {},
	"audit":        {},
	"replay":       {},
}

var allowedMediaTypes = map[string]struct{}{
	"application/json":         {},
	"application/octet-stream": {},
	"application/pdf":          {},
	"application/xml":          {},
	"image/jpeg":               {},
	"image/png":                {},
	"text/csv":                 {},
	"text/html":                {},
	"text/plain":               {},
	"text/xml":                 {},
}

func New(repo Repository, cfg Config) (*Service, error) {
	root := strings.TrimSpace(cfg.Root)
	if root == "" {
		return nil, fmt.Errorf("%w: 证据根目录不能为空", ErrInvalidArgument)
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("解析证据根目录失败: %w", err)
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, fmt.Errorf("创建证据根目录失败: %w", err)
	}
	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	retention := cfg.Retention
	if retention <= 0 {
		retention = 365 * 24 * time.Hour
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Service{repo: repo, root: abs, maxBytes: maxBytes, retention: retention, now: now}, nil
}

// Put 写入一条证据并返回引用；相同内容只存一份正文。
func (s *Service) Put(ctx context.Context, content []byte, mediaType, ownerType, ownerID string, pinned bool) (*models.EvidenceRef, error) {
	normalizedType, err := normalizeMediaType(mediaType)
	if err != nil {
		return nil, err
	}
	if _, ok := allowedOwnerTypes[ownerType]; !ok {
		return nil, fmt.Errorf("%w: owner_type 不受支持", ErrInvalidArgument)
	}
	if _, err := uuid.Parse(strings.TrimSpace(ownerID)); err != nil {
		return nil, fmt.Errorf("%w: owner_id 必须为 UUID", ErrInvalidArgument)
	}
	if int64(len(content)) > s.maxBytes {
		return nil, fmt.Errorf("%w: 上限 %d 字节", ErrTooLarge, s.maxBytes)
	}

	sum := sha256.Sum256(content)
	hexSum := hex.EncodeToString(sum[:])
	path := s.blobPath(hexSum)
	if err := s.writeBlob(path, content); err != nil {
		return nil, err
	}
	blob := &models.EvidenceBlob{
		SHA256:      sum[:],
		SHA256Hex:   hexSum,
		MediaType:   normalizedType,
		SizeBytes:   int64(len(content)),
		StoragePath: path,
		CreatedAt:   s.now(),
	}
	if _, err := s.repo.CreateEvidenceBlob(ctx, blob); err != nil {
		return nil, fmt.Errorf("登记证据正文失败: %w", err)
	}

	ref := &models.EvidenceRef{
		ID:             uuid.NewString(),
		BlobSHA:        sum[:],
		BlobSHAHex:     hexSum,
		OwnerType:      ownerType,
		OwnerID:        ownerID,
		RetentionUntil: s.now().Add(s.retention),
		Pinned:         pinned,
		CreatedAt:      s.now(),
		MediaType:      normalizedType,
		SizeBytes:      int64(len(content)),
	}
	if err := s.repo.CreateEvidenceRef(ctx, ref); err != nil {
		return nil, fmt.Errorf("登记证据引用失败: %w", err)
	}
	return ref, nil
}

// Read 读取引用对应的正文，并在返回前校验大小与哈希。
func (s *Service) Read(ctx context.Context, refID string) ([]byte, *models.EvidenceRef, error) {
	ref, err := s.repo.GetEvidenceRef(ctx, refID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, ErrRefNotFound
		}
		return nil, nil, err
	}
	blob, err := s.repo.GetEvidenceBlob(ctx, ref.BlobSHA)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, ErrBlobNotFound
		}
		return nil, nil, err
	}
	if !s.withinRoot(blob.StoragePath) {
		return nil, nil, fmt.Errorf("%w: 存储路径越界", ErrIntegrity)
	}
	data, err := os.ReadFile(blob.StoragePath)
	if err != nil {
		return nil, nil, fmt.Errorf("读取证据正文失败: %w", err)
	}
	if int64(len(data)) != blob.SizeBytes {
		return nil, nil, fmt.Errorf("%w: 长度不一致", ErrIntegrity)
	}
	sum := sha256.Sum256(data)
	if !equalDigest(sum[:], blob.SHA256) {
		return nil, nil, fmt.Errorf("%w: 哈希不一致", ErrIntegrity)
	}
	return data, ref, nil
}

// Get 读取引用元数据，不返回正文。
func (s *Service) Get(ctx context.Context, refID string) (*models.EvidenceRef, error) {
	ref, err := s.repo.GetEvidenceRef(ctx, refID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrRefNotFound
		}
		return nil, err
	}
	return ref, nil
}

// Refs 列出资源关联的证据引用。
func (s *Service) Refs(ctx context.Context, ownerType, ownerID string) ([]*models.EvidenceRef, error) {
	if _, ok := allowedOwnerTypes[ownerType]; !ok {
		return nil, fmt.Errorf("%w: owner_type 不受支持", ErrInvalidArgument)
	}
	return s.repo.ListEvidenceRefsByOwner(ctx, ownerType, ownerID)
}

// Delete 删除引用；仅当引用归零时删除正文与磁盘文件。
func (s *Service) Delete(ctx context.Context, refID string) error {
	ref, err := s.repo.GetEvidenceRef(ctx, refID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrRefNotFound
		}
		return err
	}
	if ref.Pinned {
		return ErrPinned
	}
	sha, err := s.repo.DeleteEvidenceRef(ctx, refID)
	if err != nil {
		return err
	}
	path, err := s.repo.DeleteEvidenceBlobIfUnreferenced(ctx, sha)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	if !s.withinRoot(path) {
		return fmt.Errorf("%w: 存储路径越界", ErrIntegrity)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("删除证据文件失败: %w", err)
	}
	return nil
}

// PinOwner 在报告生成后固定资源证据，报告删除前不进入清理候选。
func (s *Service) PinOwner(ctx context.Context, ownerType, ownerID string, pinned bool) (int64, error) {
	if _, ok := allowedOwnerTypes[ownerType]; !ok {
		return 0, fmt.Errorf("%w: owner_type 不受支持", ErrInvalidArgument)
	}
	return s.repo.PinEvidenceRefsByOwner(ctx, ownerType, ownerID, pinned)
}

func (s *Service) blobPath(hexSum string) string {
	return filepath.Join(s.root, hexSum[0:2], hexSum[2:4], hexSum)
}

func (s *Service) writeBlob(path string, content []byte) error {
	if info, err := os.Stat(path); err == nil && info.Size() == int64(len(content)) {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("创建证据目录失败: %w", err)
	}
	temp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("创建证据临时文件失败: %w", err)
	}
	tempName := temp.Name()
	defer func() {
		_ = os.Remove(tempName)
	}()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(content); err != nil {
		_ = temp.Close()
		return fmt.Errorf("写入证据正文失败: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(tempName, path)
}

func (s *Service) withinRoot(path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(s.root, abs)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func normalizeMediaType(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("%w: media_type 不能为空", ErrInvalidArgument)
	}
	parsed, _, err := mime.ParseMediaType(value)
	if err != nil {
		return "", fmt.Errorf("%w: media_type 格式不合法", ErrInvalidArgument)
	}
	parsed = strings.ToLower(parsed)
	if _, ok := allowedMediaTypes[parsed]; !ok {
		return "", fmt.Errorf("%w: %s", ErrUnsupportedMediaType, parsed)
	}
	return parsed, nil
}

func equalDigest(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var diff byte
	for i := range left {
		diff |= left[i] ^ right[i]
	}
	return diff == 0
}
