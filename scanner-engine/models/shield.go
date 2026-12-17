package models

import "time"

// ShieldPolicy 是站点级防护策略，版本号用于 shield 热加载判断。
type ShieldPolicy struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	ParanoiaLevel      int       `json:"paranoia_level"`
	InboundThreshold   int       `json:"inbound_threshold"`
	OutboundThreshold  int       `json:"outbound_threshold"`
	RequestBodyLimit   int64     `json:"request_body_limit"`
	ResponseBodyLimit  int64     `json:"response_body_limit"`
	RateLimitPerSecond int       `json:"rate_limit_per_second"`
	ResponseCheck      bool      `json:"response_check"`
	RuleExclusions     []string  `json:"rule_exclusions"`
	Version            int64     `json:"version"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// ShieldHostname 是站点路由键；只有 verified_at 非空才进入数据面。
type ShieldHostname struct {
	Hostname          string    `json:"hostname"`
	SiteID            string    `json:"site_id"`
	VerificationToken string    `json:"verification_token,omitempty"`
	VerifiedAt        time.Time `json:"verified_at,omitempty"`
	LastCheckedAt     time.Time `json:"last_checked_at,omitempty"`
	LastError         string    `json:"last_error,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
}

// Verified 表示域名已完成归属验证。
func (h *ShieldHostname) Verified() bool { return !h.VerifiedAt.IsZero() }

// ShieldSite 是反向代理站点配置。
type ShieldSite struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	UpstreamURL string           `json:"upstream_url"`
	TLSMode     string           `json:"tls_mode"`
	PolicyID    string           `json:"policy_id"`
	Mode        string           `json:"mode"`      // observe / block
	FailMode    string           `json:"fail_mode"` // open / closed
	Enabled     bool             `json:"enabled"`
	Version     int64            `json:"version"`
	Hostnames   []ShieldHostname `json:"hostnames"`
	Policy      *ShieldPolicy    `json:"policy,omitempty"`
	CreatedAt   time.Time        `json:"created_at"`
	UpdatedAt   time.Time        `json:"updated_at"`
}

// ShieldRoute 是 shield 数据面运行时的只读路由快照。
type ShieldRoute struct {
	SiteID             string
	SiteName           string
	Hostname           string
	UpstreamURL        string
	TLSMode            string
	Mode               string
	FailMode           string
	PolicyID           string
	ParanoiaLevel      int
	InboundThreshold   int
	OutboundThreshold  int
	RequestBodyLimit   int64
	ResponseBodyLimit  int64
	ResponseCheck      bool
	RuleExclusions     []string
	RateLimitPerSecond int
	PolicyVersion      int64
	// Patches 是该站点处于 observe/active 的闭环虚拟补丁。
	Patches []ShieldPatch
}

// ShieldPatch 是注入 WAF 的闭环规则；状态决定 observe 只记录、active 可阻断。
type ShieldPatch struct {
	SiteID     string
	ProposalID string
	RuleID     int
	Status     string
	RuleText   string
}

// ShieldRuleVersion 记录规则输入版本；编译器不可序列化，shield 加载时重编译。
type ShieldRuleVersion struct {
	ID        string    `json:"id"`
	Source    string    `json:"source"`
	Version   string    `json:"version"`
	SHA256Hex string    `json:"sha256,omitempty"`
	RuleCount int       `json:"rule_count"`
	Active    bool      `json:"active"`
	CreatedAt time.Time `json:"created_at"`
}

// ShieldRuleHit 是事件中记录的单条规则命中。
type ShieldRuleHit struct {
	RuleID   int    `json:"rule_id"`
	Message  string `json:"message,omitempty"`
	Severity string `json:"severity,omitempty"`
	Data     string `json:"data,omitempty"`
}

// ShieldEvent 是防护数据面事件；detail 由调用方限制体积后写入。
type ShieldEvent struct {
	ID            string                 `json:"id"`
	SiteID        string                 `json:"site_id"`
	RequestID     string                 `json:"request_id,omitempty"`
	ClientIP      string                 `json:"client_ip,omitempty"`
	Method        string                 `json:"method"`
	Path          string                 `json:"path"`
	Action        string                 `json:"action"` // pass / detected / blocked / rate_limited / error
	InboundScore  int                    `json:"inbound_score"`
	OutboundScore int                    `json:"outbound_score"`
	Rules         []ShieldRuleHit        `json:"rules"`
	CWE           []string               `json:"cwe,omitempty"`
	DurationMs    int                    `json:"duration_ms"`
	RequestBytes  int64                  `json:"request_bytes"`
	ResponseBytes int64                  `json:"response_bytes"`
	Fingerprint   []byte                 `json:"-"`
	Sampled       bool                   `json:"sampled"`
	SampleRate    float64                `json:"sample_rate"`
	Detail        map[string]interface{} `json:"detail,omitempty"`
	OccurredAt    time.Time              `json:"occurred_at"`
	CreatedAt     time.Time              `json:"created_at"`
}
