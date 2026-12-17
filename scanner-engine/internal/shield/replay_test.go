package shield

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"skryx/scanner/models"
)

func newReplayProxy(t *testing.T, upstream string, token string) *Proxy {
	t.Helper()
	proxy := NewProxy(nil, zap.NewNop())
	if token != "" {
		proxy.SetReplayToken(token)
	}
	proxy.SetRoutes([]*models.ShieldRoute{{
		SiteID: uuid.NewString(), SiteName: "replay", Hostname: "replay.test",
		UpstreamURL: upstream, Mode: "observe", FailMode: "open", PolicyID: "replay-policy",
		ParanoiaLevel: 1, InboundThreshold: 5, OutboundThreshold: 4,
		RequestBodyLimit: 1 << 20, ResponseBodyLimit: 1 << 20, PolicyVersion: 1,
	}})
	t.Cleanup(proxy.Close)
	return proxy
}

// TestProxyReplaySimulation 验证回放仿真只做 WAF 判定、不转发上游，并严格校验令牌。
func TestProxyReplaySimulation(t *testing.T) {
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	proxy := newReplayProxy(t, upstream.URL, "replay-secret")

	normal := httptest.NewRecorder()
	proxy.ServeHTTP(normal, httptest.NewRequest(http.MethodGet, "http://replay.test/ok", nil))
	if normal.Code != http.StatusOK || upstreamHits != 1 {
		t.Fatalf("普通请求必须转发上游: status=%d hits=%d", normal.Code, upstreamHits)
	}

	unauthorized := httptest.NewRequest(http.MethodGet, "http://replay.test/ok", nil)
	unauthorized.Header.Set("X-Skryx-Replay", "wrong-token")
	unauthorizedRecorder := httptest.NewRecorder()
	proxy.ServeHTTP(unauthorizedRecorder, unauthorized)
	if unauthorizedRecorder.Code != http.StatusBadRequest || upstreamHits != 1 {
		t.Fatalf("错误令牌必须拒绝且不转发: status=%d hits=%d", unauthorizedRecorder.Code, upstreamHits)
	}

	benign := httptest.NewRequest(http.MethodGet, "http://replay.test/ok", nil)
	benign.Header.Set("X-Skryx-Replay", "replay-secret")
	benignRecorder := httptest.NewRecorder()
	proxy.ServeHTTP(benignRecorder, benign)
	if benignRecorder.Code != http.StatusNoContent || upstreamHits != 1 {
		t.Fatalf("正常回放样本必须 204 且不触达上游: status=%d hits=%d", benignRecorder.Code, upstreamHits)
	}
	if verdict := benignRecorder.Header().Get("X-Skryx-Verdict"); verdict != "pass" {
		t.Fatalf("verdict = %q", verdict)
	}

	attack := httptest.NewRequest(http.MethodGet,
		"http://replay.test/search?q=1%27%20OR%20%271%27%3D%271", nil)
	attack.Header.Set("X-Skryx-Replay", "replay-secret")
	attackRecorder := httptest.NewRecorder()
	proxy.ServeHTTP(attackRecorder, attack)
	if attackRecorder.Code != http.StatusForbidden || upstreamHits != 1 {
		t.Fatalf("观察模式回放仍应判定命中: status=%d hits=%d", attackRecorder.Code, upstreamHits)
	}
	if verdict := attackRecorder.Header().Get("X-Skryx-Verdict"); verdict != "block" {
		t.Fatalf("verdict = %q", verdict)
	}
}

// TestProxyReplayRequiresConfiguredToken 验证数据面未配置令牌时拒绝一切回放头。
func TestProxyReplayRequiresConfiguredToken(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	proxy := newReplayProxy(t, upstream.URL, "")
	request := httptest.NewRequest(http.MethodGet, "http://replay.test/ok", nil)
	request.Header.Set("X-Skryx-Replay", "any")
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", recorder.Code)
	}
}

// TestPatchRulesObserveDowngrade 验证 observe 提案注入时降级为只记录动作。
func TestPatchRulesObserveDowngrade(t *testing.T) {
	lines, signature := patchRules([]models.ShieldPatch{{
		ProposalID: uuid.NewString(), RuleID: 990100, Status: models.ProposalObserve,
		RuleText: `SecRule ARGS:q "@rx attack" "id:990100,phase:2,deny,status:403,log,msg:'t'"`,
	}})
	if len(lines) != 1 || signature == "" {
		t.Fatalf("lines=%v signature=%q", lines, signature)
	}
	if strings.Contains(lines[0], "deny,status:403") || !strings.Contains(lines[0], "pass,log") {
		t.Fatalf("observe 补丁必须降级为 pass: %s", lines[0])
	}

	activeLines, activeSignature := patchRules([]models.ShieldPatch{{
		ProposalID: uuid.NewString(), RuleID: 990100, Status: models.ProposalActive,
		RuleText: `SecRule ARGS:q "@rx attack" "id:990100,phase:2,deny,status:403,log,msg:'t'"`,
	}})
	if !strings.Contains(activeLines[0], "deny,status:403") {
		t.Fatalf("active 补丁必须保留阻断: %s", activeLines[0])
	}
	if activeSignature == signature {
		t.Fatal("状态变化必须改变补丁签名")
	}
}
