package models

import "time"

// EvidenceBlob 是内容寻址的证据正文，同一 SHA-256 只存一份。
type EvidenceBlob struct {
	SHA256      []byte    `json:"-"`
	SHA256Hex   string    `json:"sha256"`
	MediaType   string    `json:"media_type"`
	SizeBytes   int64     `json:"size_bytes"`
	StoragePath string    `json:"-"`
	CreatedAt   time.Time `json:"created_at"`
}

// EvidenceRef 把证据正文挂到具体资源上，支持多引用与 pinned 保护。
type EvidenceRef struct {
	ID             string    `json:"id"`
	BlobSHA        []byte    `json:"-"`
	BlobSHAHex     string    `json:"blob_sha"`
	OwnerType      string    `json:"owner_type"`
	OwnerID        string    `json:"owner_id"`
	RetentionUntil time.Time `json:"retention_until,omitempty"`
	Pinned         bool      `json:"pinned"`
	CreatedAt      time.Time `json:"created_at"`
	MediaType      string    `json:"media_type,omitempty"`
	SizeBytes      int64     `json:"size_bytes,omitempty"`
}

// Verification 是一次独立验证记录，证据通过 evidence_ref 关联。
type Verification struct {
	ID          string                 `json:"id"`
	FindingID   string                 `json:"finding_id"`
	AuthzID     string                 `json:"authz_id,omitempty"`
	Class       string                 `json:"class"`
	Verifier    string                 `json:"verifier"`
	Status      string                 `json:"status"` // pending / running / verified / failed / inconclusive
	Result      map[string]interface{} `json:"result"`
	Error       string                 `json:"error,omitempty"`
	EvidenceRef string                 `json:"evidence_ref,omitempty"`
	StartedAt   time.Time              `json:"started_at,omitempty"`
	FinishedAt  time.Time              `json:"finished_at,omitempty"`
	CreatedAt   time.Time              `json:"created_at"`
}

// OASTToken 为一次带外验证签发唯一子域名。
type OASTToken struct {
	Token     string    `json:"token"`
	Host      string    `json:"host"`
	FindingID string    `json:"finding_id,omitempty"`
	AuthzID   string    `json:"authz_id,omitempty"`
	Status    string    `json:"status"` // active / expired / revoked
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// OASTInteraction 是 DNS/HTTP 收集器捕获到的回调，仅保存最小必要字段。
type OASTInteraction struct {
	ID          string                 `json:"id"`
	Token       string                 `json:"token"`
	FindingID   string                 `json:"finding_id,omitempty"`
	Protocol    string                 `json:"protocol"` // dns / http
	RemoteAddr  string                 `json:"remote_addr,omitempty"`
	QueryName   string                 `json:"query_name,omitempty"`
	Method      string                 `json:"method,omitempty"`
	Path        string                 `json:"path,omitempty"`
	UserAgent   string                 `json:"user_agent,omitempty"`
	Detail      map[string]interface{} `json:"detail,omitempty"`
	Fingerprint []byte                 `json:"-"`
	OccurredAt  time.Time              `json:"occurred_at"`
	ReceivedAt  time.Time              `json:"received_at"`
}

// ExploitRun 是受控利用的一次运行记录，S2/S3 必须绑定一次性审批。
type ExploitRun struct {
	ID         string                 `json:"id"`
	FindingID  string                 `json:"finding_id"`
	AuthzID    string                 `json:"authz_id,omitempty"`
	ApprovalID string                 `json:"approval_id,omitempty"`
	Capability string                 `json:"capability"` // S2 / S3
	Module     string                 `json:"module"`
	Status     string                 `json:"status"` // pending_approval / approved / running / succeeded / failed / aborted
	Params     map[string]interface{} `json:"params"`
	Limits     map[string]interface{} `json:"limits"`
	OutputRef  string                 `json:"output_ref,omitempty"`
	Error      string                 `json:"error,omitempty"`
	StartedAt  time.Time              `json:"started_at,omitempty"`
	FinishedAt time.Time              `json:"finished_at,omitempty"`
	CreatedAt  time.Time              `json:"created_at"`
}
