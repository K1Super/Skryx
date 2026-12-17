package scan

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"skryx/scanner/models"
)

const (
	templateSetCustom   = "custom"
	templateSetOfficial = "official"
	maxTemplateKeys     = 200
	maxScanTags         = 50
	maxScopeEntries     = 50
	maxPathPrefixLen    = 200
	maxConcurrency      = 2000
)

// defaultSeverities 未显式指定模板范围时的默认检测级别，保证开箱可用且避免全量模板扫描。
var defaultSeverities = []string{"critical", "high"}

var (
	tagPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	severitySet = map[string]struct{}{
		"critical": {},
		"high":     {},
		"medium":   {},
		"low":      {},
		"info":     {},
		"unknown":  {},
	}
)

// scanRequest 入参校验后的扫描请求，隔离原始 map 与内部执行参数。
type scanRequest struct {
	targetRaw     string
	targets       []string
	name          string
	targetType    string
	authzID       string
	maxDepth      int
	timeout       int
	concurrency   int
	scope         []string
	excludePaths  []string
	templateSet   string
	templateKeys  []string
	templateDir   string
	templateFiles []string
	tags          []string
	severities    []string
	headers       map[string]string
	login         *models.ScanLogin
}

// parseScanRequest 校验扫描入参并解析模板范围。
// 模板键只允许来自模板索引，避免调用方通过路径字符串指定任意文件。
func (e *Service) parseScanRequest(req map[string]interface{}) (*scanRequest, error) {
	targetRaw := strings.TrimSpace(asString(req["target"]))
	if targetRaw == "" {
		return nil, errors.New("target 不能为空")
	}
	targets := splitTargets(targetRaw)
	if len(targets) == 0 {
		return nil, errors.New("target 格式不合法")
	}

	name := strings.TrimSpace(asString(req["name"]))
	if name == "" {
		name = targets[0]
	}
	targetType := asString(req["targetType"])
	if targetType == "" {
		targetType = "web"
	}
	authzID := strings.TrimSpace(asString(req["authzId"]))
	if authzID == "" {
		authzID = strings.TrimSpace(asString(req["authz_id"]))
	}
	if authzID == "" {
		// 单元测试可能只构造解析器；生产环境 authorizer 必然存在，缺失授权一律拒绝。
		if e.authorizer != nil {
			return nil, errors.New("必须绑定授权记录 authzId")
		}
	}

	tags, err := normalizeTags(stringSlice(req["tags"]))
	if err != nil {
		return nil, err
	}
	severities, err := normalizeSeverities(stringSlice(req["severities"]))
	if err != nil {
		return nil, err
	}
	scope, err := normalizePathPrefixes(stringSlice(req["scope"]), "扫描范围")
	if err != nil {
		return nil, err
	}
	excludePaths, err := normalizePathPrefixes(stringSlice(req["excludePaths"]), "排除路径")
	if err != nil {
		return nil, err
	}

	concurrency := intValue(req["concurrency"], 0)
	if concurrency <= 0 {
		concurrency = e.cfg.Concurrency
	}
	if concurrency <= 0 {
		concurrency = 500
	}
	if concurrency > maxConcurrency {
		return nil, fmt.Errorf("并发数需在 1-%d 之间", maxConcurrency)
	}

	headers, err := parseHeaders(req)
	if err != nil {
		return nil, err
	}
	login, err := parseScanLogin(req["login"])
	if err != nil {
		return nil, err
	}

	request := &scanRequest{
		targetRaw:    targetRaw,
		targets:      targets,
		name:         name,
		targetType:   targetType,
		authzID:      authzID,
		maxDepth:     intValue(req["maxDepth"], e.cfg.MaxDepth),
		timeout:      intValue(req["timeout"], e.cfg.Timeout),
		concurrency:  concurrency,
		scope:        scope,
		excludePaths: excludePaths,
		tags:         tags,
		severities:   severities,
		headers:      headers,
		login:        login,
	}

	keys := normalizeKeys(stringSlice(req["templateKeys"]))
	if len(keys) > maxTemplateKeys {
		return nil, fmt.Errorf("单次任务最多选择 %d 个模板", maxTemplateKeys)
	}
	if len(keys) > 0 {
		files, invalid, nonHTTP := e.templateIndex.Resolve(keys)
		if len(invalid) > 0 {
			return nil, fmt.Errorf("模板不存在: %s", strings.Join(invalid, ", "))
		}
		if len(nonHTTP) > 0 {
			return nil, fmt.Errorf("仅支持 HTTP 模板: %s", strings.Join(nonHTTP, ", "))
		}
		if len(files) == 0 {
			return nil, errors.New("未解析到可执行模板")
		}
		// 显式选择模板时不再按标签/级别过滤，避免残留筛选条件把已选模板排除。
		request.templateSet = "selected"
		request.templateKeys = keys
		request.tags = nil
		request.severities = nil
		request.templateFiles = files
		return request, nil
	}

	templateSet := strings.ToLower(strings.TrimSpace(asString(req["templateSet"])))
	if templateSet == "" {
		templateSet = templateSetOfficial
	}
	switch templateSet {
	case templateSetCustom:
		request.templateSet = templateSet
		request.templateDir = e.cfg.TemplatesDir
	case templateSetOfficial:
		if len(tags) == 0 && len(severities) == 0 {
			severities = append([]string(nil), defaultSeverities...)
			request.severities = severities
		}
		if e.templateIndex.SourceCount(templateSetOfficial) == 0 {
			return nil, errors.New("官方模板库不可用，请检查模板目录")
		}
		request.templateSet = templateSet
		// 扫描入口只有 URL 输入，限定 HTTP 模板子树可避免 DNS/网络等协议模板误入任务。
		request.templateDir = filepath.Join(e.cfg.OfficialTemplatesDir, "http")
	default:
		return nil, errors.New("templateSet 仅支持 custom 或 official")
	}
	return request, nil
}

func normalizeTags(values []string) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		tag := strings.ToLower(strings.TrimSpace(value))
		if tag == "" {
			continue
		}
		if !tagPattern.MatchString(tag) {
			return nil, fmt.Errorf("标签格式不合法: %s", value)
		}
		if _, ok := seen[tag]; ok {
			continue
		}
		seen[tag] = struct{}{}
		out = append(out, tag)
		if len(out) > maxScanTags {
			return nil, fmt.Errorf("标签数量不能超过 %d 个", maxScanTags)
		}
	}
	return out, nil
}

func normalizeSeverities(values []string) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		severity := strings.ToLower(strings.TrimSpace(value))
		if severity == "" {
			continue
		}
		if _, ok := severitySet[severity]; !ok {
			return nil, fmt.Errorf("严重级别不合法: %s", value)
		}
		if _, ok := seen[severity]; ok {
			continue
		}
		seen[severity] = struct{}{}
		out = append(out, severity)
	}
	return out, nil
}

func normalizeKeys(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		key := strings.TrimSpace(value)
		if key == "" {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	return out
}

// normalizePathPrefixes 将范围与排除项归一为以 / 开头的路径前缀。
// 拒绝查询串、片段与控制字符，避免把 URL 语义混入前缀匹配。
func normalizePathPrefixes(values []string, field string) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		prefix := strings.TrimSpace(value)
		if prefix == "" {
			continue
		}
		if len(prefix) > maxPathPrefixLen {
			return nil, fmt.Errorf("%s单项长度不能超过 %d", field, maxPathPrefixLen)
		}
		if strings.ContainsAny(prefix, "?#\r\n\t") {
			return nil, fmt.Errorf("%s不能包含查询串、片段或控制字符: %s", field, value)
		}
		if !strings.HasPrefix(prefix, "/") {
			prefix = "/" + prefix
		}
		prefix = strings.TrimSuffix(prefix, "/")
		if prefix == "" {
			prefix = "/"
		}
		if _, ok := seen[prefix]; ok {
			continue
		}
		seen[prefix] = struct{}{}
		out = append(out, prefix)
		if len(out) > maxScopeEntries {
			return nil, fmt.Errorf("%s数量不能超过 %d 个", field, maxScopeEntries)
		}
	}
	return out, nil
}
