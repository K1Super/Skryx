package models

import "time"

// 规则提案状态机：draft → compiled → observe → active → retired；任一阶段可 rejected。
const (
	ProposalDraft    = "draft"
	ProposalCompiled = "compiled"
	ProposalObserve  = "observe"
	ProposalActive   = "active"
	ProposalRetired  = "retired"
	ProposalRejected = "rejected"
)

// 提案策略：优先复用 CRS 阈值，CRS 未覆盖时生成参数级虚拟补丁。
const (
	ProposalStrategyCRSThreshold = "crs_threshold"
	ProposalStrategyVirtualPatch = "virtual_patch"
)

// LoopProposal 是 finding 到防护规则的一次闭环提案。
type LoopProposal struct {
	ID        string `json:"id"`
	FindingID string `json:"finding_id"`
	SiteID    string `json:"site_id"`
	PolicyID  string `json:"policy_id"`
	Title     string `json:"title"`
	CWE       string `json:"cwe,omitempty"`
	Category  string `json:"category,omitempty"`
	Strategy  string `json:"strategy"`
	Status    string `json:"status"`
	RuleID    int    `json:"rule_id"`
	RuleText  string `json:"rule_text"`
	// Diagnosis 是最近一次编译诊断，draft 状态下可为空。
	Diagnosis ProposalDiagnosis `json:"diagnosis"`
	RuleDiff  string            `json:"rule_diff,omitempty"`
	// Sample 保存生成规则时的输入摘要（路径、参数、特征），不回写原始 payload。
	Sample      map[string]interface{} `json:"sample,omitempty"`
	Version     int64                  `json:"version"`
	CompiledAt  time.Time              `json:"compiled_at,omitempty"`
	DeployedAt  time.Time              `json:"deployed_at,omitempty"`
	ActivatedAt time.Time              `json:"activated_at,omitempty"`
	RetiredAt   time.Time              `json:"retired_at,omitempty"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
}

// ProposalDiagnosis 是编译诊断结果；errors 为空且 ok 为真才允许部署。
type ProposalDiagnosis struct {
	OK        bool                 `json:"ok"`
	Errors    []ProposalDiagnostic `json:"errors"`
	Warnings  []string             `json:"warnings"`
	CheckedAt time.Time            `json:"checked_at,omitempty"`
}

// ProposalDiagnostic 是单条结构化诊断，line 为规则文本中的行号。
type ProposalDiagnostic struct {
	Line       int    `json:"line"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	Suggestion string `json:"suggestion,omitempty"`
}

// 回放状态：running → passed / failed / inconclusive。
const (
	LoopReplayRunning      = "running"
	LoopReplayPassed       = "passed"
	LoopReplayFailed       = "failed"
	LoopReplayInconclusive = "inconclusive"
)

// 回放样本类型。
const (
	LoopSampleAttack   = "attack"
	LoopSampleBusiness = "business"
)

// ReplaySample 是打到 shield 数据面的回放请求；业务样本不含敏感正文。
type LoopReplaySample struct {
	ID       string            `json:"id"`
	SiteID   string            `json:"site_id"`
	Kind     string            `json:"kind"`
	CWE      string            `json:"cwe,omitempty"`
	Hostname string            `json:"hostname,omitempty"`
	Method   string            `json:"method"`
	Path     string            `json:"path"`
	Headers  map[string]string `json:"headers,omitempty"`
	Body     string            `json:"body,omitempty"`
	Source   string            `json:"source"`
	// RequiresConfirm 表示样本来自高危利用，默认不参与自动回放。
	RequiresConfirm bool      `json:"requires_confirm"`
	CreatedAt       time.Time `json:"created_at"`
}

// ReplayRun 是一次回放验证的结果快照。
type LoopReplayRun struct {
	ID                string                 `json:"id"`
	ProposalID        string                 `json:"proposal_id"`
	SiteID            string                 `json:"site_id"`
	ProposalVersion   int64                  `json:"proposal_version"`
	Status            string                 `json:"status"`
	AttackTotal       int                    `json:"attack_total"`
	AttackBlocked     int                    `json:"attack_blocked"`
	BusinessTotal     int                    `json:"business_total"`
	BusinessBlocked   int                    `json:"business_blocked"`
	BlockRate         float64                `json:"block_rate"`
	FalsePositiveRate float64                `json:"false_positive_rate"`
	MinAttack         int                    `json:"min_attack"`
	MinBusiness       int                    `json:"min_business"`
	ThresholdBlock    float64                `json:"threshold_block"`
	ThresholdFP       float64                `json:"threshold_fp"`
	Detail            map[string]interface{} `json:"detail,omitempty"`
	StartedAt         time.Time              `json:"started_at"`
	FinishedAt        time.Time              `json:"finished_at,omitempty"`
	CreatedAt         time.Time              `json:"created_at"`
}

// ProposalCWECount 是按 CWE 聚合的提案状态计数。
type ProposalCWECount struct {
	CWE      string
	Total    int
	Draft    int
	Compiled int
	Observe  int
	Active   int
	Retired  int
	Rejected int
}

// ReplayCWEAgg 是按 CWE 聚合的回放结果。
type ReplayCWEAgg struct {
	CWE             string
	Runs            int
	Passed          int
	Failed          int
	Inconclusive    int
	AttackTotal     int
	AttackBlocked   int
	BusinessTotal   int
	BusinessBlocked int
}

// SiteLoopSummary 是站点维度的闭环与样本概览。
type SiteLoopSummary struct {
	SiteID          string `json:"site_id"`
	SiteName        string `json:"site_name"`
	Proposals       int    `json:"proposals"`
	Active          int    `json:"active"`
	AttackSamples   int    `json:"attack_samples"`
	BusinessSamples int    `json:"business_samples"`
}

// CoverageRate 是覆盖率或有效率的分子分母口径。
type CoverageRate struct {
	Covered int     `json:"covered"`
	Total   int     `json:"total"`
	Rate    float64 `json:"rate"`
}

// LoopCWEStat 是分漏洞类的闭环覆盖率明细。
type LoopCWEStat struct {
	CWE               string  `json:"cwe"`
	Title             string  `json:"title,omitempty"`
	Proposals         int     `json:"proposals"`
	Active            int     `json:"active"`
	Observe           int     `json:"observe"`
	Replays           int     `json:"replays"`
	Passed            int     `json:"passed"`
	BlockRate         float64 `json:"block_rate"`
	FalsePositiveRate float64 `json:"false_positive_rate"`
	Covered           bool    `json:"covered"`
	Verifiable        bool    `json:"verifiable"`
}

// LoopReplaySummary 是统计窗口内的回放汇总。
type LoopReplaySummary struct {
	Runs            int `json:"runs"`
	Passed          int `json:"passed"`
	Failed          int `json:"failed"`
	Inconclusive    int `json:"inconclusive"`
	AttackTotal     int `json:"attack_total"`
	AttackBlocked   int `json:"attack_blocked"`
	BusinessTotal   int `json:"business_total"`
	BusinessBlocked int `json:"business_blocked"`
}

// LoopClosureStats 是闭环覆盖率报表，只统计有 CWE 映射且经过回放验证的规则。
type LoopClosureStats struct {
	GeneratedAt       time.Time         `json:"generated_at"`
	Days              int               `json:"days"`
	Protection        CoverageRate      `json:"protection"`
	Verification      CoverageRate      `json:"verification"`
	EffectiveRate     float64           `json:"effective_rate"`
	FalsePositiveRate float64           `json:"false_positive_rate"`
	ProposalTotal     int               `json:"proposal_total"`
	ProposalsByStatus map[string]int    `json:"proposals_by_status"`
	Replay            LoopReplaySummary `json:"replay"`
	ByCWE             []LoopCWEStat     `json:"by_cwe"`
	BySite            []SiteLoopSummary `json:"by_site"`
}
