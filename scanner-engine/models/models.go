package models

import (
	"time"
)

/**
 * 数据模型定义
 * 包含扫描任务、漏洞、目标信息等核心数据结构
 */

// ScanTask 扫描任务
type ScanTask struct {
	ID           string            `json:"id"`
	TaskNo       int64             `json:"task_no"`
	Name         string            `json:"name"`
	Target       string            `json:"target"`        // 目标URL或IP
	TargetType   string            `json:"target_type"`   // web, api, host
	Scope        []string          `json:"scope"`         // 扫描范围
	ExcludePaths []string          `json:"exclude_paths"` // 排除路径
	Cookies      []Cookie          `json:"cookies"`       // 登录Cookie
	Headers      map[string]string `json:"headers"`       // 自定义请求头
	Concurrency  int               `json:"concurrency"`   // 并发数
	MaxDepth     int               `json:"max_depth"`     // 最大深度
	Timeout      int               `json:"timeout"`       // 超时时间(秒)
	Status       string            `json:"status"`        // pending, running, completed, failed, stopped
	MaxSeverity  string            `json:"max_severity"`  // 该任务命中的最高危等级
	TemplateSet  string            `json:"template_set,omitempty"`
	TemplateKeys []string          `json:"template_keys,omitempty"`
	Tags         []string          `json:"tags,omitempty"`
	Severities   []string          `json:"severities,omitempty"`
	JobID        int64             `json:"-"` // River 任务 ID
	CreatedBy    string            `json:"created_by"`
	CreatedAt    time.Time         `json:"created_at"`
	StartedAt    time.Time         `json:"started_at,omitempty"`
	CompletedAt  time.Time         `json:"completed_at,omitempty"`
	TargetInfo   *TargetInfo       `json:"target_info,omitempty"`
	Statistics   *TaskStatistics   `json:"statistics,omitempty"`
}

// Cookie Cookie信息
type Cookie struct {
	Domain   string `json:"domain"`
	Name     string `json:"name"`
	Value    string `json:"value"`
	Path     string `json:"path"`
	HTTPOnly bool   `json:"http_only"`
	Secure   bool   `json:"secure"`
}

// TaskStatistics 任务统计
type TaskStatistics struct {
	TotalURLs   int `json:"total_urls"`
	ScannedURLs int `json:"scanned_urls"`
	VulnCount   int `json:"vuln_count"`
}

// Vulnerability 漏洞信息
type Vulnerability struct {
	ID              string                 `json:"id"`
	TaskID          string                 `json:"task_id"`
	Type            string                 `json:"type"`     // 漏洞类型名称
	Category        string                 `json:"category"` // 分类: injection, xss, access_control, etc.
	Severity        string                 `json:"severity"` // critical, high, medium, low, info
	URL             string                 `json:"url"`
	Method          string                 `json:"method"`
	Parameter       string                 `json:"parameter"`   // 漏洞参数名
	Payload         string                 `json:"payload"`     // 成功利用的Payload
	Evidence        string                 `json:"evidence"`    // 漏洞证据（响应中的关键内容）
	Description     string                 `json:"description"` // 漏洞描述
	Solution        string                 `json:"solution"`    // 修复建议
	Reference       []string               `json:"reference"`   // 参考链接
	CVSS            float64                `json:"cvss"`        // CVSS评分
	CWE             string                 `json:"cwe"`         // CWE编号
	Confidence      string                 `json:"confidence"`  // high: 模板提取到证据；medium: 仅匹配命中
	Status          string                 `json:"status"`      // unverified, confirmed, false_positive, fixed
	FoundAt         time.Time              `json:"found_at"`
	StatusUpdatedAt time.Time              `json:"status_updated_at,omitempty"`
	VerifiedAt      time.Time              `json:"verified_at,omitempty"`
	FixedAt         time.Time              `json:"fixed_at,omitempty"`
	Tags            []string               `json:"tags"` // 标签: owasp-top10, cwe-89, etc.
	Metadata        map[string]interface{} `json:"metadata,omitempty"`
}

// ProxyFlow 被动代理捕获的单次请求/响应流量。
type ProxyFlow struct {
	ID              string            `json:"id"`
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	Host            string            `json:"host"`
	Path            string            `json:"path"`
	StatusCode      int               `json:"status_code"`
	ReqHeaders      map[string]string `json:"req_headers,omitempty"`
	ReqBody         string            `json:"req_body,omitempty"`
	RespHeaders     map[string]string `json:"resp_headers,omitempty"`
	RespBody        string            `json:"resp_body,omitempty"`
	ContentType     string            `json:"content_type"`
	RequestSize     int64             `json:"request_size"`
	ResponseSize    int64             `json:"response_size"`
	DurationMs      int               `json:"duration_ms"`
	HasRequestBody  bool              `json:"has_request_body"`
	HasResponseBody bool              `json:"has_response_body"`
	CreatedAt       time.Time         `json:"created_at"`
}

// TargetInfo 目标信息
type TargetInfo struct {
	URL        string    `json:"url"`
	IPAddress  string    `json:"ip_address"`
	ServerType string    `json:"server_type"`
	Technology []string  `json:"technology"`
	CMS        string    `json:"cms"`
	Framework  string    `json:"framework"`
	StatusCode int       `json:"status_code"`
	Title      string    `json:"title"`
	OpenPorts  []int     `json:"open_ports"`
	SSLInfo    *SSLInfo  `json:"ssl_info,omitempty"`
	WAF        bool      `json:"waf_detected"`
	Time       time.Time `json:"time"`
}

// SSLInfo SSL证书信息
type SSLInfo struct {
	Issuer       string    `json:"issuer"`
	Subject      string    `json:"subject"`
	ValidFrom    time.Time `json:"valid_from"`
	ValidTo      time.Time `json:"valid_to"`
	IsValid      bool      `json:"is_valid"`
	Version      string    `json:"version"`
	CipherSuites []string  `json:"cipher_suites"`
}

// ScanReport 扫描报告快照，生成后与任务后续变化解耦。
type ScanReport struct {
	ID              string           `json:"id"`
	TaskID          string           `json:"task_id"`
	Title           string           `json:"title"`
	TaskName        string           `json:"task_name"`
	TaskStatus      string           `json:"task_status"`
	TaskType        string           `json:"task_type"`
	Target          string           `json:"target"`
	TaskCreatedAt   time.Time        `json:"task_created_at,omitempty"`
	TaskStartedAt   time.Time        `json:"task_started_at,omitempty"`
	TaskCompletedAt time.Time        `json:"task_completed_at,omitempty"`
	GeneratedAt     time.Time        `json:"generated_at"`
	Summary         ReportSummary    `json:"summary"`
	Vulnerabilities []*Vulnerability `json:"vulnerabilities"`
	Statistics      ReportStatistics `json:"statistics"`
	Format          string           `json:"format"`
}

// ReportMeta 报告历史列表项，不包含漏洞明细。
type ReportMeta struct {
	ID        string        `json:"id"`
	TaskID    string        `json:"task_id"`
	Title     string        `json:"title"`
	TaskName  string        `json:"task_name"`
	Target    string        `json:"target"`
	Summary   ReportSummary `json:"summary"`
	CreatedAt time.Time     `json:"created_at"`
}

// ReportSummary 报告摘要
type ReportSummary struct {
	CriticalCount int     `json:"critical_count"`
	HighCount     int     `json:"high_count"`
	MediumCount   int     `json:"medium_count"`
	LowCount      int     `json:"low_count"`
	InfoCount     int     `json:"info_count"`
	TotalCount    int     `json:"total_count"`
	RiskScore     float64 `json:"risk_score"` // 0-10
}

// ReportStatistics 报告统计
type ReportStatistics struct {
	TotalURLs         int            `json:"total_urls"`
	TotalScannedURLs  int            `json:"total_scanned_urls"`
	ScanDuration      string         `json:"scan_duration"`
	VulnsByCategory   map[string]int `json:"vulns_by_category"`
	VulnsBySeverity   map[string]int `json:"vulns_by_severity"`
	TopAffectedURLs   []string       `json:"top_affected_urls"`
	VulnDensity       float64        `json:"vuln_density"`
	FalsePositiveRate float64        `json:"false_positive_rate"`
}

// ScanSummary 全量扫描结果汇总。
// TotalFindings 为历史全部发现数；严重度分布只统计未关闭结果（排除误报与已修复）。
type ScanSummary struct {
	TotalTasks    int `json:"total_tasks"`
	ActiveTasks   int `json:"active_tasks"`
	TotalFindings int `json:"total_findings"`
	OpenFindings  int `json:"open_findings"`
	CriticalCount int `json:"critical_count"`
	HighCount     int `json:"high_count"`
	MediumCount   int `json:"medium_count"`
	LowCount      int `json:"low_count"`
	InfoCount     int `json:"info_count"`
}
