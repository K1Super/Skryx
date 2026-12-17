package models

import "time"

// ReplayRun 是一次只读请求重放记录；响应正文以证据引用保存。
type ReplayRun struct {
	ID              string            `json:"id"`
	AuthzID         string            `json:"authz_id"`
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	RequestHeaders  map[string]string `json:"request_headers"`
	StatusCode      int               `json:"status_code"`
	ResponseHeaders map[string]string `json:"response_headers"`
	DurationMs      int               `json:"duration_ms"`
	EvidenceRef     string            `json:"evidence_ref,omitempty"`
	Error           string            `json:"error,omitempty"`
	CreatedAt       time.Time         `json:"created_at"`
}
