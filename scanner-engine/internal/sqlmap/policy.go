package sqlmap

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
)

/**
 * policy.go - sqlmap 高危能力策略
 *
 * os-shell、文件读写、全量导出等选项会把「网页配置扫描」提升为宿主或目标侧
 * 命令执行能力。API 与反向代理层永久拒绝这些选项；
 * 高危能力只能经由审批后的受控利用模块执行，不存在全局放行开关。
 */

// dangerousOptionKeys 永久禁止的 sqlmapapi 选项。
var dangerousOptionKeys = map[string]struct{}{
	"osCmd":      {},
	"osShell":    {},
	"osPwn":      {},
	"fileRead":   {},
	"fileWrite":  {},
	"fileDest":   {},
	"dumpAll":    {},
	"configFile": {},
	"outputDir":  {},
	"tmpDir":     {},
}

// ValidateOptions 校验选项集合，命中高危项即拒绝并返回清单。
func ValidateOptions(options map[string]interface{}) error {
	blocked := make([]string, 0, 2)
	for key := range options {
		if _, ok := dangerousOptionKeys[key]; ok {
			blocked = append(blocked, key)
		}
	}
	if len(blocked) == 0 {
		return nil
	}
	sort.Strings(blocked)
	return fmt.Errorf("危险选项只能通过审批后的受控利用执行: %s", strings.Join(blocked, ", "))
}

// ValidateProxyRequest 在转发前检查发往 sqlmapapi 的 option/set 请求体。
// 非 JSON 或空请求体交由上游自行判断，这里只负责危险选项拦截。
func ValidateProxyRequest(r *http.Request) error {
	if r.Method != http.MethodPost {
		return nil
	}
	if !strings.HasPrefix(r.URL.Path, "/api/sqlmap/proxy/option/") || !strings.HasSuffix(r.URL.Path, "/set") {
		return nil
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("读取选项请求失败: %w", err)
	}
	_ = r.Body.Close()
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	if len(body) == 0 {
		return nil
	}

	var options map[string]interface{}
	if err := json.Unmarshal(body, &options); err != nil {
		return nil
	}
	return ValidateOptions(options)
}
