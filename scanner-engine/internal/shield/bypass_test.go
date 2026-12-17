package shield

import (
	"sync"
	"testing"

	"skryx/scanner/models"
)

var bypassEngineCache struct {
	once   sync.Once
	engine *wafEngine
	err    error
}

func bypassEngine(t *testing.T) *wafEngine {
	t.Helper()
	bypassEngineCache.once.Do(func() {
		bypassEngineCache.engine, bypassEngineCache.err = buildWAF(wafBuildConfig{
			PolicyID: "bypass-policy", Mode: "block", ParanoiaLevel: 1,
			InboundThreshold: 5, OutboundThreshold: 4,
			RequestBodyLimit: 1 << 20, ResponseBodyLimit: 1 << 20,
		})
	})
	if bypassEngineCache.err != nil {
		t.Fatalf("构建 WAF 失败: %v", bypassEngineCache.err)
	}
	return bypassEngineCache.engine
}

type bypassCase struct {
	name        string
	method      string
	uri         string
	contentType string
	body        string
	headers     map[string]string
}

// evaluateBypass 在真实 WAF 引擎上执行一次事务，返回是否会被阻断与命中规则。
func evaluateBypass(t *testing.T, engine *wafEngine, item bypassCase) (bool, []models.ShieldRuleHit) {
	t.Helper()
	tx := engine.waf.NewTransaction()
	tx.ProcessConnection("127.0.0.1", 1234, "", 0)
	tx.ProcessURI(item.uri, item.method, "HTTP/1.1")
	tx.AddRequestHeader("Host", "bypass.test")
	tx.AddRequestHeader("User-Agent", "Skryx-Bypass/1.0")
	tx.AddRequestHeader("Accept", "*/*")
	if item.contentType != "" {
		tx.AddRequestHeader("Content-Type", item.contentType)
	}
	for key, value := range item.headers {
		tx.AddRequestHeader(key, value)
	}
	interruption := tx.ProcessRequestHeaders()
	if interruption == nil {
		if item.body != "" {
			if _, _, err := tx.WriteRequestBody([]byte(item.body)); err != nil {
				t.Fatalf("%s: 写入请求体失败: %v", item.name, err)
			}
		}
		// 即使没有正文也要进入 phase 2，否则请求体与参数规则不会执行。
		interruption, _ = tx.ProcessRequestBody()
	}
	outcome := engine.finish(tx)
	return interruption != nil || outcome.WouldBlock, outcome.Rules
}

// TestWAFBypassCorpus 是 WAF 绕过与规则回归语料：
// mustBlock 语料必须被阻断，business 语料不得被阻断。
func TestWAFBypassCorpus(t *testing.T) {
	engine := bypassEngine(t)

	mustBlock := []bypassCase{
		{name: "sqli 明文", method: "GET", uri: "/search?id=1%27%20OR%20%271%27%3D%271"},
		{name: "sqli union", method: "GET",
			uri: "/search?id=1%20UNION%20SELECT%20username%2Cpassword%20FROM%20users"},
		{name: "sqli 注释穿插", method: "GET",
			uri: "/search?id=1%27%2F*x*%2FOR%2F*y*%2F%271%27%3D%271"},
		{name: "sqli 大小写混淆", method: "GET", uri: "/search?id=1%27%20oR%20%271%27%3D%271"},
		{name: "sqli 空白替代", method: "GET", uri: "/search?id=1%27%09OR%0A%271%27%3D%271"},
		{name: "xss script", method: "GET", uri: "/q?x=%3Cscript%3Ealert(1)%3C%2Fscript%3E"},
		{name: "xss 事件属性", method: "GET", uri: "/q?x=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E"},
		{name: "路径遍历", method: "GET", uri: "/download?file=..%2F..%2F..%2Fetc%2Fpasswd"},
		{name: "命令注入替换", method: "GET", uri: "/ping?cmd=%60whoami%60"},
		{name: "sqli 表单正文", method: "POST", uri: "/login",
			contentType: "application/x-www-form-urlencoded",
			body:        "username=1%27%20OR%20%271%27%3D%271&password=x"},
		{name: "sqli JSON 正文", method: "POST", uri: "/api/search",
			contentType: "application/json", body: `{"q":"1' OR '1'='1"}`},
	}
	for _, item := range mustBlock {
		blocked, hits := evaluateBypass(t, engine, item)
		if !blocked {
			t.Errorf("攻击样本未被阻断: %s（命中 %d 条规则）", item.name, len(hits))
		}
	}

	shouldDetect := []bypassCase{
		{name: "sqli 双重编码", method: "GET",
			uri: "/search?id=1%2527%2520OR%2520%25271%2527%253D%25271"},
		{name: "xss 双重编码", method: "GET",
			uri: "/q?x=%253Cscript%253Ealert(1)%253C%252Fscript%253E"},
		{name: "扫描器 UA", method: "GET", uri: "/", headers: map[string]string{"User-Agent": "sqlmap/1.7"}},
		// PL1 下这些样本会命中规则但评分未达阻断阈值；记录为已知局限，
		// 需要阻断时提高 paranoia_level 或收紧站点阈值。
		{name: "命令注入管道", method: "GET", uri: "/ping?cmd=%7Cid"},
		{name: "命令注入分号", method: "GET", uri: "/ping?cmd=%3Bcat%20%2Fetc%2Fpasswd"},
		{name: "命令注入 cat", method: "GET", uri: "/ping?cmd=cat%20%2Fetc%2Fpasswd"},
	}
	for _, item := range shouldDetect {
		_, hits := evaluateBypass(t, engine, item)
		if len(hits) == 0 {
			t.Errorf("样本未命中任何规则: %s", item.name)
		}
	}

	business := []bypassCase{
		{name: "搜索", method: "GET", uri: "/search?q=hello%20world"},
		{name: "分页", method: "GET", uri: "/api/items?page=2&size=20"},
		{name: "文章路径", method: "GET", uri: "/articles/2024/hello-world"},
		{name: "登录表单", method: "POST", uri: "/login",
			contentType: "application/x-www-form-urlencoded",
			body:        "username=alice&password=secret123"},
		{name: "JSON 下单", method: "POST", uri: "/api/orders",
			contentType: "application/json", body: `{"item":"book","count":2}`},
		{name: "中文查询", method: "GET", uri: "/search?q=%E5%AE%89%E5%85%A8"},
	}
	for _, item := range business {
		blocked, hits := evaluateBypass(t, engine, item)
		if blocked {
			t.Errorf("业务样本被阻断: %s（命中 %#v）", item.name, hits)
		}
	}
}
