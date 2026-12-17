package loop

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/corazawaf/coraza/v3"

	"skryx/scanner/models"
)

var (
	rxPattern        = regexp.MustCompile(`"@rx\s+([^"]+)"`)
	ruleIDPattern    = regexp.MustCompile(`\bid:(\d+)`)
	nestedQuantifier = regexp.MustCompile(`\((?:\?:)?[^)]*[+*][^)]*\)[+*]`)
)

// Diagnose 使用 Coraza 解析规则文本并返回结构化诊断。
// 逐条编译可以定位到具体行号；诊断不执行规则，不触碰数据面。
func Diagnose(ruleText string) models.ProposalDiagnosis {
	diagnosis := models.ProposalDiagnosis{
		OK:        true,
		Errors:    []models.ProposalDiagnostic{},
		Warnings:  []string{},
		CheckedAt: time.Now().UTC(),
	}
	text := strings.TrimSpace(ruleText)
	if text == "" {
		addDiagnostic(&diagnosis, 1, "empty_rule", "规则文本不能为空", "先由发现生成草案，或手工补全 SecLang 规则")
		return diagnosis
	}
	if len(ruleText) > maxRuleTextBytes {
		addDiagnostic(&diagnosis, 1, "rule_too_large",
			fmt.Sprintf("规则文本超过 %d 字节", maxRuleTextBytes), "拆分为多个提案，避免单条规则集过大")
	}
	if countRules(text) > maxRuleCount {
		addDiagnostic(&diagnosis, 1, "too_many_rules",
			fmt.Sprintf("规则条数超过 %d 条上限", maxRuleCount), "把无关规则拆分为独立提案，便于单独回放与回滚")
	}

	seenIDs := map[int]int{}
	count := 0
	for index, line := range strings.Split(text, "\n") {
		lineNo := index + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !supportedDirective(trimmed) {
			addDiagnostic(&diagnosis, lineNo, "unsupported_directive",
				"只允许 SecRule 与 SecAction 语句",
				"删除或不支持的指令移到 CRS/虚拟补丁之外维护")
			continue
		}
		count++
		if idMatch := ruleIDPattern.FindStringSubmatch(trimmed); len(idMatch) == 2 {
			if id, err := strconv.Atoi(idMatch[1]); err == nil {
				if previous, ok := seenIDs[id]; ok {
					addDiagnostic(&diagnosis, lineNo, "duplicate_rule_id",
						fmt.Sprintf("规则 ID %d 与第 %d 行重复", id, previous),
						"每条规则使用唯一 ID，提案规则区间为 990100-990989")
				} else {
					seenIDs[id] = lineNo
				}
			}
		}
		if err := compileStatement(trimmed); err != nil {
			addDiagnostic(&diagnosis, lineNo, classifyCompileError(err),
				err.Error(), suggestionFor(classifyCompileError(err)))
			continue
		}
		for _, match := range rxPattern.FindAllStringSubmatch(trimmed, -1) {
			pattern := match[1]
			if len(pattern) > maxRegexBytes {
				addDiagnostic(&diagnosis, lineNo, "regex_too_long",
					fmt.Sprintf("正则长度 %d 超过 %d 字节", len(pattern), maxRegexBytes),
					"改用参数级特征或更窄的字符类")
			}
			if strings.Count(pattern, ".*") > 2 {
				diagnosis.Warnings = append(diagnosis.Warnings,
					fmt.Sprintf("第 %d 行正则包含多个 .*，可能放大误报", lineNo))
			}
			if nestedQuantifier.MatchString(pattern) {
				diagnosis.Warnings = append(diagnosis.Warnings,
					fmt.Sprintf("第 %d 行正则存在嵌套量词，注意回溯开销", lineNo))
			}
		}
	}
	if count == 0 && len(diagnosis.Errors) == 0 {
		addDiagnostic(&diagnosis, 1, "no_rule", "没有可编译的规则语句", "补全 SecRule 或 SecAction 语句")
	}
	diagnosis.OK = len(diagnosis.Errors) == 0
	return diagnosis
}

func addDiagnostic(diagnosis *models.ProposalDiagnosis, line int, code, message, suggestion string) {
	diagnosis.Errors = append(diagnosis.Errors, models.ProposalDiagnostic{
		Line: line, Code: code, Message: message, Suggestion: suggestion,
	})
	diagnosis.OK = false
}

func supportedDirective(statement string) bool {
	return strings.HasPrefix(statement, "SecRule ") || strings.HasPrefix(statement, "SecAction ")
}

// compileStatement 用最小配置单独编译一条语句，隔离错误定位。
func compileStatement(statement string) error {
	_, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(statement))
	return err
}

func classifyCompileError(err error) string {
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "variable"):
		return "invalid_variable"
	case strings.Contains(message, "operator"):
		return "invalid_operator"
	case strings.Contains(message, "action"):
		return "invalid_action"
	case strings.Contains(message, "regex"), strings.Contains(message, "regexp"):
		return "invalid_regex"
	case strings.Contains(message, "rule id"), strings.Contains(message, "id is required"):
		return "invalid_rule_id"
	case strings.Contains(message, "phase"):
		return "invalid_phase"
	default:
		return "compile_error"
	}
}

func suggestionFor(code string) string {
	switch code {
	case "invalid_variable":
		return "检查变量名与集合写法，例如 ARGS:name、REQUEST_URI"
	case "invalid_operator":
		return "检查操作符，例如 @rx、@beginsWith、@contains"
	case "invalid_action":
		return "检查动作拼写与分隔符，动作之间用逗号分隔"
	case "invalid_regex":
		return "检查正则语法与转义，避免未闭合的分组"
	case "invalid_rule_id":
		return "SecRule 必须包含 id 动作，且保持在 990100-990989 区间"
	case "invalid_phase":
		return "Phase 1 用于请求头与 URI，Phase 2 用于请求正文"
	default:
		return "对照 Coraza SecLang 语法修正后重新编译"
	}
}
