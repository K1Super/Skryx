package shield

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"skryx/scanner/models"
)

// durationBuckets 是防护附加延迟直方图的桶边界（秒），覆盖 1ms-10s。
var durationBuckets = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type requestKey struct {
	site   string
	mode   string
	action string
}

type ruleHitKey struct {
	ruleID   int
	severity string
}

// Metrics 是 shield 数据面的进程内指标注册表，按 Prometheus 文本格式暴露。
// 并发写入使用互斥锁；标签基数由站点数与规则数决定，均有上限。
type Metrics struct {
	mu sync.Mutex

	requests map[requestKey]uint64
	statuses map[int]uint64
	ruleHits map[ruleHitKey]uint64
	upstream map[string]uint64
	tls      map[string]uint64

	durationCount uint64
	durationSum   float64
	buckets       [13]uint64
}

// NewMetrics 创建空指标注册表。
func NewMetrics() *Metrics {
	return &Metrics{
		requests: map[requestKey]uint64{},
		statuses: map[int]uint64{},
		ruleHits: map[ruleHitKey]uint64{},
		upstream: map[string]uint64{},
		tls:      map[string]uint64{},
	}
}

// ObserveRequest 记录一次请求的处置、状态码与耗时。
func (m *Metrics) ObserveRequest(site, mode, action string, status int, duration time.Duration) {
	if m == nil {
		return
	}
	seconds := duration.Seconds()
	if seconds < 0 {
		seconds = 0
	}
	m.mu.Lock()
	m.requests[requestKey{site: site, mode: mode, action: action}]++
	m.statuses[status]++
	m.durationCount++
	m.durationSum += seconds
	for index, bound := range durationBuckets {
		if seconds <= bound {
			m.buckets[index]++
		}
	}
	if status == 500 || status == 502 || status == 504 {
		m.upstream[site]++
	}
	m.mu.Unlock()
}

// ObserveRules 累加规则命中次数。
func (m *Metrics) ObserveRules(rules []models.ShieldRuleHit) {
	if m == nil || len(rules) == 0 {
		return
	}
	m.mu.Lock()
	for _, rule := range rules {
		m.ruleHits[ruleHitKey{ruleID: rule.RuleID, severity: rule.Severity}]++
	}
	m.mu.Unlock()
}

// ObserveTLS 记录 TLS 握手结果：ok、unknown_sni、missing_cert、acme_error。
func (m *Metrics) ObserveTLS(result string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.tls[result]++
	m.mu.Unlock()
}

// Write 输出计数类指标文本。
func (m *Metrics) Write(w io.Writer) {
	if m == nil {
		return
	}
	m.mu.Lock()
	requests := make(map[requestKey]uint64, len(m.requests))
	for key, value := range m.requests {
		requests[key] = value
	}
	statuses := make(map[int]uint64, len(m.statuses))
	for key, value := range m.statuses {
		statuses[key] = value
	}
	ruleHits := make(map[ruleHitKey]uint64, len(m.ruleHits))
	for key, value := range m.ruleHits {
		ruleHits[key] = value
	}
	upstream := make(map[string]uint64, len(m.upstream))
	for key, value := range m.upstream {
		upstream[key] = value
	}
	tlsStats := make(map[string]uint64, len(m.tls))
	for key, value := range m.tls {
		tlsStats[key] = value
	}
	durationCount, durationSum, buckets := m.durationCount, m.durationSum, m.buckets
	m.mu.Unlock()

	fmt.Fprintf(w, "# HELP skryx_shield_requests_total 防护数据面请求数与处置\n")
	fmt.Fprintf(w, "# TYPE skryx_shield_requests_total counter\n")
	requestKeys := make([]requestKey, 0, len(requests))
	for key := range requests {
		requestKeys = append(requestKeys, key)
	}
	sort.Slice(requestKeys, func(i, j int) bool {
		if requestKeys[i].site != requestKeys[j].site {
			return requestKeys[i].site < requestKeys[j].site
		}
		if requestKeys[i].mode != requestKeys[j].mode {
			return requestKeys[i].mode < requestKeys[j].mode
		}
		return requestKeys[i].action < requestKeys[j].action
	})
	for _, key := range requestKeys {
		fmt.Fprintf(w, "skryx_shield_requests_total{site=\"%s\",mode=\"%s\",action=\"%s\"} %d\n",
			escapeLabel(key.site), escapeLabel(key.mode), escapeLabel(key.action), requests[key])
	}

	fmt.Fprintf(w, "# HELP skryx_shield_responses_total 防护数据面响应状态码分布\n")
	fmt.Fprintf(w, "# TYPE skryx_shield_responses_total counter\n")
	statusCodes := make([]int, 0, len(statuses))
	for code := range statuses {
		statusCodes = append(statusCodes, code)
	}
	sort.Ints(statusCodes)
	for _, code := range statusCodes {
		fmt.Fprintf(w, "skryx_shield_responses_total{status=\"%d\"} %d\n", code, statuses[code])
	}

	fmt.Fprintf(w, "# HELP skryx_shield_request_duration_seconds 防护数据面请求总耗时\n")
	fmt.Fprintf(w, "# TYPE skryx_shield_request_duration_seconds histogram\n")
	for index, bound := range durationBuckets {
		fmt.Fprintf(w, "skryx_shield_request_duration_seconds_bucket{le=\"%s\"} %d\n",
			formatFloat(bound), buckets[index])
	}
	fmt.Fprintf(w, "skryx_shield_request_duration_seconds_bucket{le=\"+Inf\"} %d\n", durationCount)
	fmt.Fprintf(w, "skryx_shield_request_duration_seconds_sum %s\n", formatFloat(durationSum))
	fmt.Fprintf(w, "skryx_shield_request_duration_seconds_count %d\n", durationCount)

	fmt.Fprintf(w, "# HELP skryx_shield_rule_hits_total WAF 规则命中次数\n")
	fmt.Fprintf(w, "# TYPE skryx_shield_rule_hits_total counter\n")
	ruleKeys := make([]ruleHitKey, 0, len(ruleHits))
	for key := range ruleHits {
		ruleKeys = append(ruleKeys, key)
	}
	sort.Slice(ruleKeys, func(i, j int) bool {
		if ruleKeys[i].ruleID != ruleKeys[j].ruleID {
			return ruleKeys[i].ruleID < ruleKeys[j].ruleID
		}
		return ruleKeys[i].severity < ruleKeys[j].severity
	})
	for _, key := range ruleKeys {
		fmt.Fprintf(w, "skryx_shield_rule_hits_total{rule_id=\"%d\",severity=\"%s\"} %d\n",
			key.ruleID, escapeLabel(key.severity), ruleHits[key])
	}

	fmt.Fprintf(w, "# HELP skryx_shield_upstream_errors_total 上游错误次数\n")
	fmt.Fprintf(w, "# TYPE skryx_shield_upstream_errors_total counter\n")
	siteNames := make([]string, 0, len(upstream))
	for site := range upstream {
		siteNames = append(siteNames, site)
	}
	sort.Strings(siteNames)
	for _, site := range siteNames {
		fmt.Fprintf(w, "skryx_shield_upstream_errors_total{site=\"%s\"} %d\n", escapeLabel(site), upstream[site])
	}

	fmt.Fprintf(w, "# HELP skryx_shield_tls_handshakes_total TLS 握手结果\n")
	fmt.Fprintf(w, "# TYPE skryx_shield_tls_handshakes_total counter\n")
	results := make([]string, 0, len(tlsStats))
	for result := range tlsStats {
		results = append(results, result)
	}
	sort.Strings(results)
	for _, result := range results {
		fmt.Fprintf(w, "skryx_shield_tls_handshakes_total{result=\"%s\"} %d\n", escapeLabel(result), tlsStats[result])
	}
}

// escapeLabel 转义 Prometheus 标签值中的反斜杠、双引号与换行。
func escapeLabel(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return replacer.Replace(value)
}

func formatFloat(value float64) string {
	return strconv.FormatFloat(value, 'g', -1, 64)
}
