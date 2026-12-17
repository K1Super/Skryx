package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// headerNamePattern 限定自定义请求头名称，阻止把 CR/LF 或非法字符带入外部引擎参数。
var headerNamePattern = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_|~-]{1,64}$`)

func splitTargets(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';'
	})
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		value := strings.TrimSpace(field)
		if value == "" {
			continue
		}
		out = append(out, value)
	}
	return out
}

func asString(v interface{}) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

func intValue(v interface{}, fallback int) int {
	switch value := v.(type) {
	case float64:
		return int(value)
	case int:
		return value
	case json.Number:
		if parsed, err := value.Int64(); err == nil {
			return int(parsed)
		}
	}
	return fallback
}

func stringSlice(v interface{}) []string {
	items, ok := v.([]interface{})
	if !ok {
		if list, ok := v.([]string); ok {
			return list
		}
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parseHeaders(req map[string]interface{}) (map[string]string, error) {
	headers := make(map[string]string)

	rawHeaders := asString(req["headers"])
	if rawHeaders != "" {
		var parsed map[string]string
		if err := json.Unmarshal([]byte(rawHeaders), &parsed); err != nil {
			return nil, errors.New("headers 必须是 JSON 对象")
		}
		for k, v := range parsed {
			if !headerNamePattern.MatchString(k) {
				return nil, fmt.Errorf("请求头名称不合法: %s", k)
			}
			if hasHeaderControlChars(v) {
				return nil, fmt.Errorf("请求头 %s 的值包含控制字符", k)
			}
			headers[k] = v
		}
	}
	if cookies := strings.TrimSpace(asString(req["cookies"])); cookies != "" {
		if hasHeaderControlChars(cookies) {
			return nil, errors.New("cookies 包含控制字符")
		}
		headers["Cookie"] = cookies
	}
	return headers, nil
}

// hasHeaderControlChars 检查会破坏 HTTP 头语义或命令行参数的控制字符。
func hasHeaderControlChars(value string) bool {
	return strings.ContainsAny(value, "\r\n\x00")
}

func truncate(value string, maxLen int) string {
	if len(value) <= maxLen {
		return value
	}
	return value[:maxLen] + "..."
}
