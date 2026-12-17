// Package loop 实现攻防闭环：把授权发现转换为防护规则提案，编译诊断后进入观测、
// 回放验证与晋级。规则文本是唯一可序列化产物，编译对象不落库。
package loop

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"skryx/scanner/models"
)

const (
	maxRuleTextBytes = 8192
	maxRuleCount     = 8
	maxRegexBytes    = 512
	maxPathBytes     = 256
	minThreshold     = 2
)

var (
	// ErrInvalid 表示提案输入不合法。
	ErrInvalid = errors.New("闭环提案参数不合法")
	// ErrUnsupportedCWE 表示当前知识库没有该漏洞类的规则模板。
	ErrUnsupportedCWE = errors.New("该漏洞类型暂无规则模板，请手工编写规则")
)

// crsCoveredCWE 是 CRS 已覆盖的漏洞类；这些类优先通过路径阈值收紧复用 CRS。
var crsCoveredCWE = map[int]struct{}{
	22: {}, 78: {}, 79: {}, 89: {}, 98: {}, 918: {}, 1336: {},
}

// attackPatterns 是虚拟补丁的窄特征库，按 CWE 固定模板生成，不允许从 payload 自由拼接正则。
var attackPatterns = map[int]string{
	89:   `(?i)(?:'|%27)(?:\s|\+)*(?:or|and)(?:\s|\+)+(?:'|%27)?\d`,
	79:   `(?i)(?:<script[^>]*>|on(?:error|load|mouseover|focus)\s*=|javascript:)`,
	78:   "(?i)(?:;|\\||&&|\\$\\(|`)\\s*(?:id|whoami|cat|curl|wget|nc|bash|sh|uname)\\b",
	22:   `(?i)(?:\.\./|\.\.%2f|%2e%2e/){2,}`,
	918:  `(?i)(?:https?|gopher|dict|ftp)://(?:127\.0\.0\.1|localhost|169\.254\.169\.254|10\.\d|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)`,
	98:   `(?i)(?:include|require)(?:_once)?\s*\(?\s*(?:https?|ftp|php|data|expect|zip)://`,
	1336: `(?i)(?:\{\{|\$\{).{0,80}(?:config|self|_self|request|class|env|process)`,
	943:  `(?i)(?:\$where|\$ne|\$gt|\$regex|\$or|\$exists)\s*:`,
}

var cweTitles = map[int]string{
	22: "路径遍历", 78: "命令注入", 79: "跨站脚本", 89: "SQL 注入",
	98: "远程文件包含", 918: "服务端请求伪造", 1336: "模板注入",
}

var (
	paramPattern = regexp.MustCompile(`^[A-Za-z0-9_\-\.\[\]]{1,64}$`)
	cwePattern   = regexp.MustCompile(`(?i)CWE[-_ ]?(\d{1,5})|^(\d{1,5})$`)
	pathPattern  = regexp.MustCompile(`^[\x20-\x7e]{1,256}$`)
)

// normalizeCWE 从 "CWE-89"、"cwe_89"、"89" 中提取数字编号与规范名称。
func normalizeCWE(raw string) (int, string, bool) {
	match := cwePattern.FindStringSubmatch(strings.TrimSpace(raw))
	if match == nil {
		return 0, "", false
	}
	value := match[1]
	if value == "" {
		value = match[2]
	}
	number, err := strconv.Atoi(value)
	if err != nil || number <= 0 {
		return 0, "", false
	}
	return number, fmt.Sprintf("CWE-%d", number), true
}

// findingPath 提取发现路径，去掉查询串并限制为可打印 ASCII。
func findingPath(rawURL string) string {
	path := "/"
	if parsed, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && parsed.Path != "" {
		path = parsed.Path
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if len(path) > maxPathBytes || !pathPattern.MatchString(path) {
		return "/"
	}
	return path
}

// generateProposal 依据 finding 与站点策略生成提案草案；不写入数据库。
func generateProposal(finding *models.Vulnerability, site *models.ShieldSite, ruleID int, title string) (*models.LoopProposal, error) {
	if finding == nil || site == nil {
		return nil, fmt.Errorf("%w: 缺少发现或站点", ErrInvalid)
	}
	cweNumber, cweName, ok := normalizeCWE(finding.CWE)
	if !ok {
		cweNumber, cweName, ok = normalizeCWE(finding.CWEID)
	}
	if !ok {
		return nil, fmt.Errorf("%w: 发现缺少可识别的 CWE 编号", ErrUnsupportedCWE)
	}
	path := findingPath(finding.URL)
	parameter := strings.TrimSpace(finding.Parameter)
	parameterValid := paramPattern.MatchString(parameter)

	threshold := 5
	if site.Policy != nil && site.Policy.InboundThreshold > 0 {
		threshold = site.Policy.InboundThreshold
	}
	target := threshold - 2
	if target < minThreshold {
		target = minThreshold
	}

	proposal := &models.LoopProposal{
		ID:        uuid.NewString(),
		FindingID: finding.ID,
		SiteID:    site.ID,
		PolicyID:  site.PolicyID,
		Title:     strings.TrimSpace(title),
		CWE:       cweName,
		Category:  strings.TrimSpace(finding.Category),
		RuleID:    ruleID,
		Status:    models.ProposalDraft,
		Sample: map[string]interface{}{
			"path": path, "parameter": parameter, "severity": finding.Severity,
			"cwe": cweName, "threshold": target,
		},
	}
	if proposal.Title == "" {
		label := cweTitles[cweNumber]
		if label == "" {
			label = cweName
		}
		proposal.Title = fmt.Sprintf("%s %s 防护提案", cweName, label)
	}
	if len(proposal.Title) > 200 {
		proposal.Title = proposal.Title[:200]
	}

	if _, covered := crsCoveredCWE[cweNumber]; covered {
		proposal.Strategy = models.ProposalStrategyCRSThreshold
		proposal.RuleText = fmt.Sprintf(
			`SecRule REQUEST_URI "@beginsWith %s" "id:%d,phase:1,pass,nolog,msg:'Skryx 阈值提案 %d: %s 路径 %s',tag:'skryx:proposal:%s',tag:'skryx:cwe-%d',setvar:tx.inbound_anomaly_score_threshold=%d"`,
			path, ruleID, ruleID, cweName, path, proposal.ID, cweNumber, target)
		return proposal, nil
	}

	pattern, supported := attackPatterns[cweNumber]
	if !supported {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedCWE, cweName)
	}
	collection := "ARGS"
	if parameterValid {
		collection = "ARGS:" + parameter
	}
	proposal.Strategy = models.ProposalStrategyVirtualPatch
	proposal.RuleText = fmt.Sprintf(
		`SecRule %s "@rx %s" "id:%d,phase:2,deny,status:403,log,msg:'Skryx 虚拟补丁 %d: %s',tag:'skryx:proposal:%s',tag:'skryx:cwe-%d',tag:'skryx:attack',severity:'%s'"`,
		collection, pattern, ruleID, ruleID, cweName, proposal.ID, cweNumber, severityFor(finding.Severity))
	return proposal, nil
}

func severityFor(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return "CRITICAL"
	case "high":
		return "HIGH"
	case "medium":
		return "MEDIUM"
	case "low":
		return "LOW"
	default:
		return "WARNING"
	}
}

// ruleDiff 生成与空基线比较的新增 diff，供控制台展示提案变更。
func ruleDiff(ruleText string) string {
	lines := strings.Split(strings.TrimSpace(ruleText), "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		out = append(out, "+ "+line)
	}
	return strings.Join(out, "\n")
}

// validateRuleInput 在落库前做体积与数量上限检查。
func validateRuleInput(ruleText string) error {
	if strings.TrimSpace(ruleText) == "" {
		return fmt.Errorf("%w: 规则文本不能为空", ErrInvalid)
	}
	if len(ruleText) > maxRuleTextBytes {
		return fmt.Errorf("%w: 规则文本不能超过 %d 字节", ErrInvalid, maxRuleTextBytes)
	}
	if countRules(ruleText) > maxRuleCount {
		return fmt.Errorf("%w: 单个提案最多 %d 条规则", ErrInvalid, maxRuleCount)
	}
	return nil
}

// countRules 统计 SecRule/SecAction 语句数量。
func countRules(ruleText string) int {
	total := 0
	for _, line := range strings.Split(ruleText, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "SecRule ") || strings.HasPrefix(trimmed, "SecAction ") {
			total++
		}
	}
	return total
}

// sortedCWEs 返回模板覆盖的漏洞类，用于开放能力说明与自检。
func sortedCWEs() []int {
	items := make([]int, 0, len(attackPatterns))
	for cwe := range attackPatterns {
		items = append(items, cwe)
	}
	sort.Ints(items)
	return items
}

// SupportedCWEs 返回内置规则模板覆盖的 CWE 编号，供控制台展示能力边界。
func SupportedCWEs() []int { return sortedCWEs() }
