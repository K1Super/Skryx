package report

import (
	"html/template"
	"math"
	"sort"
	"strings"
	"time"

	"skryx/scanner/models"
)

var severityOrder = map[string]int{
	"critical": 5,
	"high":     4,
	"medium":   3,
	"low":      2,
	"info":     1,
}

var severityLabels = map[string]string{
	"critical": "严重",
	"high":     "高危",
	"medium":   "中危",
	"low":      "低危",
	"info":     "信息",
}

// Build 生成不可变报告快照；后续任务或结果变化不影响已生成报告。
func Build(id, title string, task *models.ScanTask, vulns []*models.Vulnerability, generatedAt time.Time) *models.ScanReport {
	items := make([]*models.Vulnerability, len(vulns))
	copy(items, vulns)
	sort.SliceStable(items, func(i, j int) bool {
		left, right := items[i], items[j]
		if severityOrder[left.Severity] != severityOrder[right.Severity] {
			return severityOrder[left.Severity] > severityOrder[right.Severity]
		}
		return left.FoundAt.After(right.FoundAt)
	})

	return &models.ScanReport{
		ID:              id,
		TaskID:          task.ID,
		Title:           title,
		TaskName:        task.Name,
		TaskStatus:      task.Status,
		TaskType:        task.TargetType,
		Target:          task.Target,
		TaskCreatedAt:   task.CreatedAt,
		TaskStartedAt:   task.StartedAt,
		TaskCompletedAt: task.CompletedAt,
		GeneratedAt:     generatedAt,
		Summary:         summarize(items),
		Vulnerabilities: items,
		Statistics:      buildStatistics(task, items),
		Format:          "html/pdf/json",
	}
}

func summarize(vulns []*models.Vulnerability) models.ReportSummary {
	summary := models.ReportSummary{TotalCount: len(vulns)}
	var weighted float64
	for _, vuln := range vulns {
		switch vuln.Severity {
		case "critical":
			summary.CriticalCount++
			weighted += 10
		case "high":
			summary.HighCount++
			weighted += 7
		case "medium":
			summary.MediumCount++
			weighted += 4
		case "low":
			summary.LowCount++
			weighted += 1
		default:
			summary.InfoCount++
		}
	}
	if summary.TotalCount > 0 {
		summary.RiskScore = math.Round(weighted/float64(summary.TotalCount)*100) / 100
	}
	return summary
}

func buildStatistics(task *models.ScanTask, vulns []*models.Vulnerability) models.ReportStatistics {
	stats := models.ReportStatistics{
		VulnsByCategory: make(map[string]int),
		VulnsBySeverity: make(map[string]int),
		TopAffectedURLs: []string{},
	}
	if task.Statistics != nil {
		stats.TotalURLs = task.Statistics.TotalURLs
		stats.TotalScannedURLs = task.Statistics.ScannedURLs
	}
	if !task.StartedAt.IsZero() && !task.CompletedAt.IsZero() {
		stats.ScanDuration = task.CompletedAt.Sub(task.StartedAt).Round(time.Second).String()
	}

	urlCounts := make(map[string]int)
	falsePositives := 0
	for _, vuln := range vulns {
		category := strings.TrimSpace(vuln.Category)
		if category == "" {
			category = "uncategorized"
		}
		stats.VulnsByCategory[category]++
		stats.VulnsBySeverity[vuln.Severity]++
		urlCounts[vuln.URL]++
		if vuln.Status == "false_positive" {
			falsePositives++
		}
	}

	type urlCount struct {
		url   string
		count int
	}
	ranked := make([]urlCount, 0, len(urlCounts))
	for url, count := range urlCounts {
		ranked = append(ranked, urlCount{url: url, count: count})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].count != ranked[j].count {
			return ranked[i].count > ranked[j].count
		}
		return ranked[i].url < ranked[j].url
	})
	for index, item := range ranked {
		if index >= 5 {
			break
		}
		stats.TopAffectedURLs = append(stats.TopAffectedURLs, item.url)
	}

	if stats.TotalScannedURLs > 0 {
		// 漏洞密度 = 漏洞数 / 已扫描 URL 数，单位是“个/URL”，不做百分比放大。
		stats.VulnDensity = math.Round(float64(len(vulns))/float64(stats.TotalScannedURLs)*100) / 100
	}
	if len(vulns) > 0 {
		stats.FalsePositiveRate = math.Round(float64(falsePositives)/float64(len(vulns))*10000) / 100
	}
	return stats
}

// Normalize 为旧快照补齐派生统计，读取历史报告时保持指标真实可解释。
func Normalize(snapshot *models.ScanReport) {
	if snapshot == nil {
		return
	}
	stats := &snapshot.Statistics
	if stats.VulnDensity == 0 && stats.TotalScannedURLs > 0 && len(snapshot.Vulnerabilities) > 0 {
		stats.VulnDensity = math.Round(float64(len(snapshot.Vulnerabilities))/float64(stats.TotalScannedURLs)*100) / 100
	}
	if stats.FalsePositiveRate == 0 && len(snapshot.Vulnerabilities) > 0 {
		falsePositives := 0
		for _, vuln := range snapshot.Vulnerabilities {
			if vuln.Status == "false_positive" {
				falsePositives++
			}
		}
		stats.FalsePositiveRate = math.Round(float64(falsePositives)/float64(len(snapshot.Vulnerabilities))*10000) / 100
	}
}

// HTML 渲染自包含、可打印的报告页面，所有内容经 html/template 转义。
func HTML(snapshot *models.ScanReport) ([]byte, error) {
	tmpl, err := template.New("report").Funcs(template.FuncMap{
		"fmtTime":   formatTime,
		"sevText":   severityText,
		"riskText":  riskText,
		"joinText":  strings.Join,
		"increment": func(index int) int { return index + 1 },
	}).Parse(reportTemplate)
	if err != nil {
		return nil, err
	}
	var output strings.Builder
	if err := tmpl.Execute(&output, snapshot); err != nil {
		return nil, err
	}
	return []byte(output.String()), nil
}

func formatTime(value time.Time) string {
	if value.IsZero() {
		return "-"
	}
	return value.Format("2006-01-02 15:04:05")
}

func severityText(severity string) string {
	if label, ok := severityLabels[strings.ToLower(severity)]; ok {
		return label
	}
	return "未知"
}

func riskText(score float64) string {
	switch {
	case score >= 8:
		return "极高风险"
	case score >= 6:
		return "高风险"
	case score >= 4:
		return "中风险"
	case score > 0:
		return "低风险"
	default:
		return "未发现风险"
	}
}

const reportTemplate = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; padding: 32px 40px; background: #ffffff; color: #1d2129;
         font-family: "Microsoft YaHei", "PingFang SC", "Segoe UI", Arial, sans-serif;
         font-size: 12px; line-height: 1.65; }
  .brand { font-size: 16px; font-weight: 700; letter-spacing: 6px; color: #1d2129; }
  h1 { font-size: 24px; margin: 6px 0 4px; font-weight: 700; }
  h2 { font-size: 16px; margin: 28px 0 12px; padding-bottom: 6px; border-bottom: 1px solid #e5e6eb; }
  .subtitle { color: #4e5969; margin: 0 0 24px; }
  .meta { width: 100%; border-collapse: collapse; margin-bottom: 20px; }
  .meta td { border: 1px solid #e5e6eb; padding: 8px 12px; vertical-align: top; }
  .meta .key { width: 110px; color: #4e5969; background: #f7f8fa; white-space: nowrap; }
  .summary { border: 1px solid #e5e6eb; padding: 16px 20px; margin-bottom: 8px; }
  .risk-line { display: flex; align-items: baseline; gap: 16px; margin-bottom: 12px; }
  .risk-score { font-size: 34px; font-weight: 700; line-height: 1; }
  .risk-label { font-size: 15px; font-weight: 600; }
  .risk-hint { color: #86909c; }
  .counts { display: flex; flex-wrap: wrap; gap: 28px; }
  .count-item { min-width: 64px; }
  .count-item .name { color: #4e5969; }
  .count-item .value { font-size: 20px; font-weight: 700; }
  .sev-critical, .sev-high { color: #f53f3f; }
  .sev-medium { color: #ff7d00; }
  .sev-low { color: #9a6b00; }
  .sev-info { color: #86909c; }
  .stats { display: flex; flex-wrap: wrap; gap: 32px; margin: 12px 0 4px; }
  .stats .item { min-width: 120px; }
  .stats .name { color: #4e5969; }
  .stats .value { font-size: 14px; font-weight: 600; }
  .vuln { border: 1px solid #e5e6eb; margin-bottom: 16px; page-break-inside: avoid; }
  .vuln-head { display: flex; justify-content: space-between; align-items: center;
               padding: 10px 14px; border-bottom: 1px solid #e5e6eb; background: #f7f8fa; }
  .vuln-head h3 { margin: 0; font-size: 14px; }
  .badge { font-size: 12px; font-weight: 700; padding: 2px 8px; border: 1px solid currentColor; }
  .vuln table { width: 100%; border-collapse: collapse; }
  .vuln td { border-bottom: 1px solid #f2f3f5; padding: 8px 14px; vertical-align: top; }
  .vuln tr:last-child td { border-bottom: none; }
  .vuln .key { width: 96px; color: #4e5969; white-space: nowrap; }
  .pre { white-space: pre-wrap; word-break: break-word; background: #f7f8fa;
         border: 1px solid #e5e6eb; padding: 8px 10px; font-family: Consolas, monospace; font-size: 11px; }
  .refs div { color: #4e5969; word-break: break-all; }
  .empty { padding: 24px; text-align: center; color: #86909c; border: 1px dashed #e5e6eb; }
  .footer { margin-top: 32px; padding-top: 10px; border-top: 1px solid #e5e6eb; color: #86909c; font-size: 11px; }
  @page { size: A4; margin: 14mm; }
  @media print { body { padding: 0; } .vuln { page-break-inside: avoid; } }
</style>
</head>
<body>
  <div class="brand">SKRYX</div>
  <h1>漏洞扫描报告</h1>
  <p class="subtitle">{{.Title}}</p>

  <table class="meta">
    <tr><td class="key">任务名称</td><td>{{if .TaskName}}{{.TaskName}}{{else}}-{{end}}</td>
        <td class="key">任务状态</td><td>{{if .TaskStatus}}{{.TaskStatus}}{{else}}-{{end}}</td></tr>
    <tr><td class="key">扫描目标</td><td colspan="3">{{if .Target}}{{.Target}}{{else}}-{{end}}</td></tr>
    <tr><td class="key">任务 ID</td><td colspan="3">{{.TaskID}}</td></tr>
    <tr><td class="key">开始时间</td><td>{{fmtTime .TaskStartedAt}}</td>
        <td class="key">完成时间</td><td>{{fmtTime .TaskCompletedAt}}</td></tr>
    <tr><td class="key">报告生成</td><td>{{fmtTime .GeneratedAt}}</td>
        <td class="key">任务类型</td><td>{{if .TaskType}}{{.TaskType}}{{else}}-{{end}}</td></tr>
  </table>

  <div class="summary">
    <div class="risk-line">
      <span class="risk-score">{{printf "%.2f" .Summary.RiskScore}}</span>
      <span class="risk-label">{{riskText .Summary.RiskScore}}</span>
      <span class="risk-hint">风险评分（0-10）</span>
    </div>
    <div class="counts">
      <div class="count-item"><div class="name">漏洞总数</div><div class="value">{{.Summary.TotalCount}}</div></div>
      <div class="count-item"><div class="name">严重</div><div class="value sev-critical">{{.Summary.CriticalCount}}</div></div>
      <div class="count-item"><div class="name">高危</div><div class="value sev-high">{{.Summary.HighCount}}</div></div>
      <div class="count-item"><div class="name">中危</div><div class="value sev-medium">{{.Summary.MediumCount}}</div></div>
      <div class="count-item"><div class="name">低危</div><div class="value sev-low">{{.Summary.LowCount}}</div></div>
      <div class="count-item"><div class="name">信息</div><div class="value sev-info">{{.Summary.InfoCount}}</div></div>
    </div>
  </div>

  <div class="stats">
    <div class="item"><div class="name">扫描 URL</div><div class="value">{{.Statistics.TotalScannedURLs}} / {{.Statistics.TotalURLs}}</div></div>
    <div class="item"><div class="name">扫描耗时</div><div class="value">{{if .Statistics.ScanDuration}}{{.Statistics.ScanDuration}}{{else}}-{{end}}</div></div>
    <div class="item"><div class="name">漏洞密度</div><div class="value">{{printf "%.2f" .Statistics.VulnDensity}} 个/URL</div></div>
    <div class="item"><div class="name">误报率</div><div class="value">{{printf "%.2f" .Statistics.FalsePositiveRate}}%</div></div>
  </div>

  <h2>漏洞明细（{{.Summary.TotalCount}}）</h2>
  {{if .Vulnerabilities}}
  {{range $index, $v := .Vulnerabilities}}
  <article class="vuln">
    <div class="vuln-head">
      <h3>{{increment $index}}. {{$v.Type}}</h3>
      <span class="badge sev-{{$v.Severity}}">{{sevText $v.Severity}}</span>
    </div>
    <table>
      <tr><td class="key">URL</td><td>{{$v.URL}}</td></tr>
      <tr><td class="key">请求方法</td><td>{{if $v.Method}}{{$v.Method}}{{else}}GET{{end}}</td></tr>
      {{if $v.Parameter}}<tr><td class="key">参数</td><td>{{$v.Parameter}}</td></tr>{{end}}
      {{if $v.Payload}}<tr><td class="key">Payload</td><td><div class="pre">{{$v.Payload}}</div></td></tr>{{end}}
      {{if $v.Evidence}}<tr><td class="key">证据</td><td><div class="pre">{{$v.Evidence}}</div></td></tr>{{end}}
      {{if $v.Description}}<tr><td class="key">描述</td><td>{{$v.Description}}</td></tr>{{end}}
      {{if $v.Solution}}<tr><td class="key">修复建议</td><td>{{$v.Solution}}</td></tr>{{end}}
      <tr><td class="key">风险标识</td><td>
        {{if $v.CWE}}{{$v.CWE}}{{end}}{{if $v.CVSS}} · CVSS {{printf "%.1f" $v.CVSS}}{{end}}
        {{if $v.Tags}} · {{joinText $v.Tags ", "}}{{end}}
      </td></tr>
      {{if $v.Reference}}<tr><td class="key">参考</td><td class="refs">{{range $v.Reference}}<div>{{.}}</div>{{end}}</td></tr>{{end}}
      <tr><td class="key">发现时间</td><td>{{fmtTime $v.FoundAt}}</td></tr>
    </table>
  </article>
  {{end}}
  {{else}}
  <div class="empty">本次扫描未发现漏洞</div>
  {{end}}

  <div class="footer">Skryx · Web 漏洞扫描与攻防验证平台 · 报告生成于 {{fmtTime .GeneratedAt}}</div>
</body>
</html>`
