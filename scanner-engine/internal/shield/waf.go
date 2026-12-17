package shield

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	"skryx/scanner/models"
)

const (
	crsVersion          = "4.25.0"
	minCRSRuleCount     = 400
	wafRequestBodyLimit = 64 << 20
)

var scorePattern = regexp.MustCompile(`Total Score:\s*(\d+)`)

// wafBuildConfig 是单个策略 + 模式对应的规则输入。
type wafBuildConfig struct {
	PolicyID          string
	Mode              string
	ParanoiaLevel     int
	InboundThreshold  int
	OutboundThreshold int
	RequestBodyLimit  int64
	ResponseBodyLimit int64
	ResponseCheck     bool
	RuleExclusions    []string
	PolicyVersion     int64
	// VirtualPatches 是闭环提案注入的 SecLang 规则行，已按提案状态转换动作。
	VirtualPatches []string
}

// wafEngine 是线程安全的 Coraza 实例与规则元数据。
type wafEngine struct {
	waf       coraza.WAF
	mode      string
	ruleCount int
	key       string
}

// wafOutcome 是单次事务的规则命中摘要。
type wafOutcome struct {
	Rules         []models.ShieldRuleHit
	CWE           []string
	InboundScore  int
	OutboundScore int
	WouldBlock    bool
	Interrupted   bool
}

func buildWAF(cfg wafBuildConfig) (*wafEngine, error) {
	if cfg.PolicyID == "" {
		return nil, errors.New("WAF 配置缺少策略")
	}
	mode := cfg.Mode
	if mode != "block" {
		mode = "observe"
	}
	paranoia := cfg.ParanoiaLevel
	if paranoia < 1 {
		paranoia = 1
	}
	if paranoia > 4 {
		paranoia = 4
	}
	inbound := cfg.InboundThreshold
	if inbound <= 0 {
		inbound = 5
	}
	outbound := cfg.OutboundThreshold
	if outbound <= 0 {
		outbound = 4
	}
	requestLimit := cfg.RequestBodyLimit
	if requestLimit < 1024 {
		requestLimit = 1 << 20
	}
	responseLimit := cfg.ResponseBodyLimit
	if responseLimit < 1024 {
		responseLimit = 1 << 20
	}

	engineMode := "DetectionOnly"
	if mode == "block" {
		engineMode = "On"
	}
	directives := []string{
		"Include @coraza.conf-recommended",
		"Include @crs-setup.conf.example",
		"Include @owasp_crs/*.conf",
		"SecRuleEngine " + engineMode,
		"SecRequestBodyAccess On",
		fmt.Sprintf("SecRequestBodyLimit %d", requestLimit),
		fmt.Sprintf("SecRequestBodyInMemoryLimit %d", minInt64(requestLimit, 1<<20)),
		fmt.Sprintf("SecResponseBodyAccess %s", boolDirective(cfg.ResponseCheck)),
		fmt.Sprintf("SecResponseBodyLimit %d", responseLimit),
		"SecResponseBodyLimitAction ProcessPartial",
		"SecResponseBodyMimeType text/html text/plain text/xml application/json application/xml",
		fmt.Sprintf(`SecAction "id:990990,phase:1,pass,nolog,setvar:tx.paranoia_level=%d"`, paranoia),
		fmt.Sprintf(`SecAction "id:990991,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=%d"`,
			inbound, outbound),
	}
	for _, id := range cfg.RuleExclusions {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, err := strconv.Atoi(id); err != nil {
			return nil, fmt.Errorf("规则排除项必须为数字 ID: %s", id)
		}
		directives = append(directives, "SecRuleRemoveById "+id)
	}
	// 闭环虚拟补丁追加在 CRS 之后；规则文本在提案编译阶段已通过 Coraza 校验。
	for _, patch := range cfg.VirtualPatches {
		if trimmed := strings.TrimSpace(patch); trimmed != "" {
			directives = append(directives, trimmed)
		}
	}

	ruleCount := countCRSRules()
	config := coraza.NewWAFConfig().
		WithRootFS(coreruleset.FS).
		WithRequestBodyAccess().
		WithRequestBodyLimit(int(requestLimit)).
		WithRequestBodyInMemoryLimit(int(minInt64(requestLimit, 1<<20))).
		WithDirectives(strings.Join(directives, "\n"))
	if cfg.ResponseCheck {
		config = config.WithResponseBodyAccess().
			WithResponseBodyLimit(int(responseLimit)).
			WithResponseBodyMimeTypes([]string{
				"text/html", "text/plain", "application/xml", "application/json", "text/xml",
			})
	}
	waf, err := coraza.NewWAF(config)
	if err != nil {
		return nil, fmt.Errorf("规则编译失败: %w", err)
	}
	if ruleCount < minCRSRuleCount {
		return nil, fmt.Errorf("CRS 规则数量异常: %d", ruleCount)
	}
	engine := &wafEngine{
		waf:       waf,
		mode:      mode,
		ruleCount: ruleCount,
		key:       fmt.Sprintf("%s|%s|%d|%d|%d|%t|%s", cfg.PolicyID, mode, paranoia, inbound, outbound, cfg.ResponseCheck, strings.Join(cfg.RuleExclusions, ",")),
	}
	if err := selfCheck(engine); err != nil {
		return nil, err
	}
	return engine, nil
}

// selfCheck 验证规则可编译、SQLi 金样本命中且正常请求不被误报。
func selfCheck(engine *wafEngine) error {
	attack := transactionFor(engine.waf, "/search?q=1%27%20OR%20%271%27%3D%271")
	matched := attack.MatchedRules()
	interruption := attack.Interruption()
	attack.ProcessLogging()
	_ = attack.Close()
	if interruption == nil && len(matched) == 0 {
		return errors.New("规则自检失败: SQLi 金样本未命中")
	}

	benign := transactionFor(engine.waf, "/health?status=ok")
	benignMatched := benign.MatchedRules()
	benignInterruption := benign.Interruption()
	benign.ProcessLogging()
	_ = benign.Close()
	if benignInterruption != nil {
		return errors.New("规则自检失败: 正常样本被阻断")
	}
	for _, rule := range benignMatched {
		id := rule.Rule().ID()
		if id >= 900000 && id < 910000 {
			continue
		}
		if rule.Rule().Severity().String() == "critical" {
			return fmt.Errorf("规则自检失败: 正常样本命中高危规则 %d", id)
		}
	}
	return nil
}

func transactionFor(waf coraza.WAF, uri string) types.Transaction {
	tx := waf.NewTransaction()
	tx.ProcessConnection("127.0.0.1", 12345, "", 0)
	tx.ProcessURI(uri, http.MethodGet, "HTTP/1.1")
	tx.AddRequestHeader("Host", "selfcheck.local")
	tx.AddRequestHeader("User-Agent", "Mozilla/5.0 (compatible; Skryx-SelfCheck/1.0)")
	tx.AddRequestHeader("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
	tx.AddRequestHeader("Accept-Language", "en-US,en;q=0.9")
	tx.AddRequestHeader("Accept-Encoding", "gzip, deflate")
	tx.AddRequestHeader("Connection", "keep-alive")
	tx.ProcessRequestHeaders()
	_, _ = tx.ProcessRequestBody()
	return tx
}

// begin 执行请求阶段检查；返回事务供后续响应阶段与命中汇总使用。
func (e *wafEngine) begin(r *http.Request, body []byte, clientIP string) (types.Transaction, *types.Interruption, error) {
	tx := e.waf.NewTransaction()
	port := 0
	if _, portText, err := splitHostPort(r.RemoteAddr); err == nil {
		port, _ = strconv.Atoi(portText)
	}
	tx.ProcessConnection(clientIP, port, "", 0)
	tx.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)
	for key, values := range r.Header {
		for _, value := range values {
			tx.AddRequestHeader(key, value)
		}
	}
	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
		tx.SetServerName(r.Host)
	}
	for _, value := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", value)
	}
	interruption := tx.ProcessRequestHeaders()
	if interruption != nil {
		return tx, interruption, nil
	}
	if len(body) > 0 {
		if _, _, err := tx.WriteRequestBody(body); err != nil {
			return tx, nil, err
		}
	}
	interruption, err := tx.ProcessRequestBody()
	if err != nil {
		return tx, nil, err
	}
	return tx, interruption, nil
}

// processResponse 执行响应头与可选响应正文检查。
func (e *wafEngine) processResponse(tx types.Transaction, response *http.Response, responseCheck bool, limit int64) (*types.Interruption, error) {
	for key, values := range response.Header {
		for _, value := range values {
			tx.AddResponseHeader(key, value)
		}
	}
	interruption := tx.ProcessResponseHeaders(response.StatusCode, response.Proto)
	if interruption != nil || !responseCheck || response.Body == nil {
		return interruption, nil
	}
	if response.ContentLength < 0 || response.ContentLength > limit {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		_ = response.Body.Close()
		return nil, err
	}
	if int64(len(body)) > limit {
		response.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), response.Body))
		return nil, nil
	}
	_ = response.Body.Close()
	response.Body = io.NopCloser(bytes.NewReader(body))
	if _, _, err := tx.WriteResponseBody(body); err != nil {
		return nil, err
	}
	return tx.ProcessResponseBody()
}

// finish 汇总命中并关闭事务；必须在记录事件后调用一次。
func (e *wafEngine) finish(tx types.Transaction) wafOutcome {
	outcome := wafOutcome{
		Rules:       []models.ShieldRuleHit{},
		CWE:         []string{},
		Interrupted: tx.Interruption() != nil,
	}
	cweSet := map[string]struct{}{}
	for _, matched := range tx.MatchedRules() {
		metadata := matched.Rule()
		id := metadata.ID()
		if id >= 900000 && id < 910000 {
			continue
		}
		if id == 990990 || id == 990991 {
			continue
		}
		outcome.Rules = append(outcome.Rules, models.ShieldRuleHit{
			RuleID:   id,
			Message:  matched.Message(),
			Severity: metadata.Severity().String(),
			Data:     matched.Data(),
		})
		switch id {
		case 949110, 949111:
			outcome.WouldBlock = true
			if score := parseScore(matched.Message()); score > outcome.InboundScore {
				outcome.InboundScore = score
			}
		case 959100:
			outcome.WouldBlock = true
			if score := parseScore(matched.Message()); score > outcome.OutboundScore {
				outcome.OutboundScore = score
			}
		}
		for _, tag := range metadata.Tags() {
			if cwe, ok := cweForTag(tag); ok {
				cweSet[cwe] = struct{}{}
			}
		}
	}
	for cwe := range cweSet {
		outcome.CWE = append(outcome.CWE, cwe)
	}
	sort.Strings(outcome.CWE)
	if outcome.InboundScore == 0 && len(outcome.Rules) > 0 {
		outcome.InboundScore = len(outcome.Rules)
	}
	tx.ProcessLogging()
	_ = tx.Close()
	return outcome
}

func parseScore(message string) int {
	match := scorePattern.FindStringSubmatch(message)
	if len(match) < 2 {
		return 0
	}
	score, _ := strconv.Atoi(match[1])
	return score
}

func cweForTag(tag string) (string, bool) {
	switch strings.ToLower(tag) {
	case "attack-sqli":
		return "CWE-89", true
	case "attack-xss":
		return "CWE-79", true
	case "attack-rce":
		return "CWE-78", true
	case "attack-ssrf":
		return "CWE-918", true
	case "attack-lfi":
		return "CWE-22", true
	case "attack-rfi":
		return "CWE-98", true
	case "attack-ssti":
		return "CWE-1336", true
	default:
		return "", false
	}
}

func boolDirective(value bool) string {
	if value {
		return "On"
	}
	return "Off"
}

func minInt64(left, right int64) int64 {
	if left < right {
		return left
	}
	return right
}

// CRSRuleInfo 计算 CRS 规则输入签名与规则数量，用于版本记录与热加载判断。
var crsInfoOnce sync.Once
var crsInfoValue string
var crsInfoHash string
var crsInfoCount int
var crsInfoErr error

var crsRuleCountOnce sync.Once
var crsRuleCountValue int
var crsRulePattern = regexp.MustCompile(`(?m)^\s*SecRule\s`)

func countCRSRules() int {
	crsRuleCountOnce.Do(func() {
		total := 0
		_ = fs.WalkDir(coreruleset.FS, ".", func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".conf") {
				return nil
			}
			data, readErr := fs.ReadFile(coreruleset.FS, path)
			if readErr != nil {
				return nil
			}
			total += len(crsRulePattern.FindAllIndex(data, -1))
			return nil
		})
		crsRuleCountValue = total
	})
	return crsRuleCountValue
}

// CRSSignatureVersion 返回当前内置 CRS 版本。
func CRSSignatureVersion() string { return crsVersion }

func CRSRuleInfo() (version, sha256Hex string, ruleCount int, err error) {
	crsInfoOnce.Do(func() {
		hash := sha256.New()
		err := fs.WalkDir(coreruleset.FS, ".", func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				return nil
			}
			data, readErr := fs.ReadFile(coreruleset.FS, path)
			if readErr != nil {
				return readErr
			}
			_, _ = hash.Write([]byte(path))
			_, _ = hash.Write(data)
			return nil
		})
		if err != nil {
			crsInfoErr = err
			return
		}
		crsInfoValue = crsVersion
		crsInfoHash = hex.EncodeToString(hash.Sum(nil))
		crsInfoCount = countCRSRules()
	})
	return crsInfoValue, crsInfoHash, crsInfoCount, crsInfoErr
}

func splitHostPort(address string) (string, string, error) {
	index := strings.LastIndexByte(address, ':')
	if index < 0 {
		return address, "", errors.New("缺少端口")
	}
	return address[:index], address[index+1:], nil
}
