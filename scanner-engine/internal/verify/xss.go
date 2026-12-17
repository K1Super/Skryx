package verify

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
)

// XSSVerifier 注入唯一探针，只有原样反射到响应正文才算验证通过；被编码则判为失败。
type XSSVerifier struct {
	factory ClientFactory
}

func NewXSSVerifier(factory ClientFactory) *XSSVerifier {
	return &XSSVerifier{factory: factory}
}

func (v *XSSVerifier) Class() string { return ClassXSS }

func (v *XSSVerifier) Verify(ctx context.Context, target *Target) (Outcome, error) {
	if target.URL == "" || target.Parameter == "" {
		return Outcome{}, ErrInvalidTarget
	}
	if target.Method != "" && !strings.EqualFold(target.Method, "GET") {
		return Outcome{Status: "inconclusive", Summary: "XSS 验证当前仅支持 GET 参数"}, nil
	}
	client, release, err := v.factory.NewClient(ctx, target.TaskID, target.AuthzID)
	if err != nil {
		return Outcome{}, err
	}
	if release != nil {
		defer release()
	}

	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return Outcome{}, err
	}
	marker := "skryx-probe-" + hex.EncodeToString(random)
	payload := "<" + marker + ">"

	original := originalParameterValue(target.URL, target.Parameter)
	baselineURL, err := BuildTargetURL(target.URL, target.Parameter, original)
	if err != nil {
		return Outcome{}, err
	}
	injectedURL, err := BuildTargetURL(target.URL, target.Parameter, payload)
	if err != nil {
		return Outcome{}, err
	}

	baseline := probe(ctx, client, "GET", baselineURL)
	injected := probe(ctx, client, "GET", injectedURL)
	evidence := map[string]interface{}{
		"class":     ClassXSS,
		"parameter": target.Parameter,
		"payload":   payload,
		"baseline":  baseline,
		"injected":  injected,
	}

	if injected.Error != "" {
		evidence["conclusion"] = "request_error"
		return Outcome{
			Status: "failed", Summary: "注入请求失败", Detail: evidence,
			Evidence: evidenceJSON(evidence), MediaType: "application/json",
		}, nil
	}
	index := strings.Index(string(injected.body), marker)
	if index < 0 {
		evidence["conclusion"] = "not_reflected"
		return Outcome{
			Status: "failed", Summary: "探针未被反射", Detail: evidence,
			Evidence: evidenceJSON(evidence), MediaType: "application/json",
		}, nil
	}
	if strings.Contains(string(injected.body), "&lt;"+marker) || strings.Contains(string(injected.body), "&#60;"+marker) {
		evidence["conclusion"] = "encoded"
		return Outcome{
			Status: "failed", Summary: "探针被 HTML 编码，无法在浏览器上下文执行",
			Detail: evidence, Evidence: evidenceJSON(evidence), MediaType: "application/json",
		}, nil
	}
	if strings.Contains(string(baseline.body), marker) {
		evidence["conclusion"] = "unexpected_baseline_echo"
		return Outcome{
			Status: "inconclusive", Summary: "基线响应包含探针，验证环境异常",
			Detail: evidence, Evidence: evidenceJSON(evidence), MediaType: "application/json",
		}, nil
	}

	evidence["conclusion"] = "reflected_raw"
	evidence["excerpt"] = excerpt(injected.body, index, 400)
	return Outcome{
		Status: "verified", Summary: "探针原样反射到响应正文，存在反射型 XSS",
		Detail: evidence, Evidence: evidenceJSON(evidence), MediaType: "application/json",
	}, nil
}
