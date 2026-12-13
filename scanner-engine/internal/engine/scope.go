package engine

import (
	"net/url"
	"strings"
)

// filterScanURLs 生成单轮实际扫描的 URL 列表。
// 入口目标始终保留；爬虫发现的 URL 必须同主机同端口，再依次应用排除与包含前缀。
func filterScanURLs(target string, discovered, scope, exclude []string) []string {
	result := make([]string, 0, len(discovered)+1)
	seen := make(map[string]struct{}, len(discovered)+1)
	appendURL := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		if _, ok := seen[value]; ok {
			return
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}

	appendURL(target)
	allowedHost := scanHost(target)
	allowedScheme := scanScheme(target)
	for _, raw := range discovered {
		parsed, ok := parseScanURL(raw)
		if !ok {
			continue
		}
		if allowedHost == "" || !strings.EqualFold(parsed.Host, allowedHost) ||
			(allowedScheme != "" && !strings.EqualFold(parsed.Scheme, allowedScheme)) {
			continue
		}
		path := parsed.Path
		if path == "" {
			path = "/"
		}
		if matchesPathPrefix(path, exclude) {
			continue
		}
		if len(scope) > 0 && !matchesPathPrefix(path, scope) {
			continue
		}
		appendURL(raw)
	}
	return result
}

func parseScanURL(raw string) (*url.URL, bool) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, false
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, false
	}
	return parsed, true
}

// scanHost 解析入口目标的 host:port；裸主机按 http 处理。
func scanHost(target string) string {
	parsed := parseTarget(target)
	if parsed == nil {
		return ""
	}
	return strings.ToLower(parsed.Host)
}

func scanScheme(target string) string {
	parsed := parseTarget(target)
	if parsed == nil {
		return ""
	}
	return strings.ToLower(parsed.Scheme)
}

func parseTarget(target string) *url.URL {
	parsed, err := url.Parse(strings.TrimSpace(target))
	if err != nil {
		return nil
	}
	if parsed.Host == "" && parsed.Path != "" {
		parsed, err = url.Parse("http://" + strings.TrimSpace(target))
		if err != nil {
			return nil
		}
	}
	return parsed
}

func matchesPathPrefix(path string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if prefix == "/" {
			return true
		}
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}
