package nuclei

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"skryx/scanner/internal/execproc"
)

// maxOutputLineBytes nuclei JSONL 单行上限。
const maxOutputLineBytes = 8 << 20

// Runner 调用官方 nuclei 二进制执行模板扫描。
type Runner struct {
	bin         string
	rateLimit   int
	concurrency int
	timeout     int
}

func NewRunner(bin string, rateLimit, concurrency, timeout int) *Runner {
	return &Runner{bin: bin, rateLimit: rateLimit, concurrency: concurrency, timeout: timeout}
}

// Result nuclei 单条 JSONL 结果。
type Result struct {
	TemplateID  string
	Name        string
	Severity    string
	Description string
	Remediation string
	Reference   []string
	Tags        []string
	CWE         string
	CVSS        float64
	MatchedAt   string
	MatcherName string
	Method      string
	StatusCode  int
	Extracted   []string
	Raw         string
}

type nucleiJSON struct {
	TemplateID string `json:"template-id"`
	MatchedAt  string `json:"matched-at"`
	Host       string `json:"host"`
	Type       string `json:"type"`
	Info       struct {
		Name           string   `json:"name"`
		Severity       string   `json:"severity"`
		Description    string   `json:"description"`
		Remediation    string   `json:"remediation"`
		Reference      []string `json:"reference"`
		Tags           []string `json:"tags"`
		Classification struct {
			CWEID     []string `json:"cwe-id"`
			CVSSScore float64  `json:"cvss-score"`
		} `json:"classification"`
	} `json:"info"`
	MatcherName      string   `json:"matcher-name"`
	ExtractedResults []string `json:"extracted-results"`
	Request          string   `json:"request"`
	Response         string   `json:"response"`
}

// RunOptions 单次扫描的模板范围与过滤条件。
// TemplateFiles 优先于 TemplatesDir：前者用于模板中心精确选择，后者用于整集扫描。
type RunOptions struct {
	TemplatesDir  string
	TemplateFiles []string
	Tags          []string
	Severities    []string
	Concurrency   int
	Timeout       int
	Headers       map[string]string
	Proxy         string
}

// Run 对一组目标执行模板扫描；多目标通过临时列表文件传入，避免命令行长度限制。
func (r *Runner) Run(ctx context.Context, targets []string, opts RunOptions) ([]Result, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("扫描目标为空")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = r.timeout
	}
	concurrency := opts.Concurrency
	if concurrency < 1 {
		concurrency = r.concurrency
	}

	args := []string{"-jsonl", "-silent", "-no-color", "-duc",
		"-timeout", strconv.Itoa(timeout),
		"-retries", "1",
		"-rate-limit", strconv.Itoa(r.rateLimit),
		"-c", strconv.Itoa(concurrency),
	}
	if strings.TrimSpace(opts.Proxy) != "" {
		args = append(args, "-proxy", opts.Proxy)
	}
	if len(targets) == 1 {
		args = append(args, "-u", targets[0])
	} else {
		listFile, err := os.CreateTemp("", "skryx-targets-*.txt")
		if err != nil {
			return nil, fmt.Errorf("创建扫描目标列表失败: %w", err)
		}
		defer func() {
			_ = listFile.Close()
			_ = os.Remove(listFile.Name())
		}()
		for _, target := range targets {
			if _, err := listFile.WriteString(target + "\n"); err != nil {
				return nil, fmt.Errorf("写入扫描目标列表失败: %w", err)
			}
		}
		if err := listFile.Close(); err != nil {
			return nil, fmt.Errorf("关闭扫描目标列表失败: %w", err)
		}
		args = append(args, "-list", listFile.Name())
	}

	switch {
	case len(opts.TemplateFiles) > 0:
		for _, file := range opts.TemplateFiles {
			args = append(args, "-t", file)
		}
	case opts.TemplatesDir != "":
		args = append(args, "-t", opts.TemplatesDir)
	default:
		return nil, fmt.Errorf("未指定扫描模板")
	}
	if len(opts.Tags) > 0 {
		args = append(args, "-tags", strings.Join(opts.Tags, ","))
	}
	if len(opts.Severities) > 0 {
		args = append(args, "-severity", strings.Join(opts.Severities, ","))
	}
	for k, v := range opts.Headers {
		args = append(args, "-H", k+": "+v)
	}
	return r.exec(ctx, args)
}

func (r *Runner) exec(ctx context.Context, args []string) ([]Result, error) {
	results := make([]Result, 0)
	_, err := execproc.Run(ctx,
		execproc.Spec{Name: "nuclei", Path: r.bin, Args: args},
		execproc.Options{MaxLineBytes: maxOutputLineBytes},
		func(line []byte) (bool, error) {
			var item nucleiJSON
			if err := json.Unmarshal(line, &item); err != nil {
				return false, nil
			}
			results = append(results, toResult(item, string(line)))
			return false, nil
		})
	if err != nil {
		return results, err
	}
	return results, nil
}

func toResult(item nucleiJSON, raw string) Result {
	cwe := ""
	if len(item.Info.Classification.CWEID) > 0 {
		cwe = item.Info.Classification.CWEID[0]
	}
	return Result{
		TemplateID:  item.TemplateID,
		Name:        item.Info.Name,
		Severity:    item.Info.Severity,
		Description: item.Info.Description,
		Remediation: item.Info.Remediation,
		Reference:   item.Info.Reference,
		Tags:        item.Info.Tags,
		CWE:         cwe,
		CVSS:        item.Info.Classification.CVSSScore,
		MatchedAt:   item.MatchedAt,
		MatcherName: item.MatcherName,
		Method:      parseMethod(item.Request),
		StatusCode:  parseStatusCode(item.Response),
		Extracted:   item.ExtractedResults,
		Raw:         raw,
	}
}

func parseMethod(raw string) string {
	line, _, _ := strings.Cut(raw, "\n")
	fields := strings.Fields(line)
	if len(fields) > 0 {
		return strings.ToUpper(fields[0])
	}
	return "GET"
}

func parseStatusCode(raw string) int {
	line, _, _ := strings.Cut(raw, "\n")
	fields := strings.Fields(line)
	if len(fields) >= 2 {
		if code, err := strconv.Atoi(fields[1]); err == nil {
			return code
		}
	}
	return 0
}
