package verify

import (
	"context"
	"net/url"
	"strings"
)

// SQLiVerifier 使用布尔差分验证注入：真条件应接近基线，假条件应显著偏离基线。
// 为避免误报，基线与真假条件各采样两次，基线不稳定时直接判为 inconclusive。
type SQLiVerifier struct {
	factory ClientFactory
}

func NewSQLiVerifier(factory ClientFactory) *SQLiVerifier {
	return &SQLiVerifier{factory: factory}
}

func (v *SQLiVerifier) Class() string { return ClassSQLi }

func (v *SQLiVerifier) Verify(ctx context.Context, target *Target) (Outcome, error) {
	if target.URL == "" || target.Parameter == "" {
		return Outcome{}, ErrInvalidTarget
	}
	if target.Method != "" && !strings.EqualFold(target.Method, "GET") {
		return Outcome{Status: "inconclusive", Summary: "SQLi 验证当前仅支持 GET 参数"}, nil
	}
	client, release, err := v.factory.NewClient(ctx, target.TaskID, target.AuthzID)
	if err != nil {
		return Outcome{}, err
	}
	if release != nil {
		defer release()
	}

	original := originalParameterValue(target.URL, target.Parameter)
	truePayload := original + `' AND '1'='1`
	falsePayload := original + `' AND '1'='2`

	baselineURL, err := BuildTargetURL(target.URL, target.Parameter, original)
	if err != nil {
		return Outcome{}, err
	}
	trueURL, err := BuildTargetURL(target.URL, target.Parameter, truePayload)
	if err != nil {
		return Outcome{}, err
	}
	falseURL, err := BuildTargetURL(target.URL, target.Parameter, falsePayload)
	if err != nil {
		return Outcome{}, err
	}

	baseline1 := probe(ctx, client, "GET", baselineURL)
	baseline2 := probe(ctx, client, "GET", baselineURL)
	true1 := probe(ctx, client, "GET", trueURL)
	true2 := probe(ctx, client, "GET", trueURL)
	false1 := probe(ctx, client, "GET", falseURL)
	false2 := probe(ctx, client, "GET", falseURL)

	evidence := map[string]interface{}{
		"class":     ClassSQLi,
		"parameter": target.Parameter,
		"baseline":  []*Probe{baseline1, baseline2},
		"true":      []*Probe{true1, true2},
		"false":     []*Probe{false1, false2},
	}

	if baseline1.Error != "" || baseline2.Error != "" {
		return Outcome{
			Status: "failed", Summary: "基线请求失败", Detail: evidence,
			Evidence: evidenceJSON(evidence), MediaType: "application/json",
		}, nil
	}
	tolerance := lengthTolerance(baseline1.Length)
	if !statusEqual(baseline1, baseline2) || !withinTolerance(baseline1.Length, baseline2.Length, tolerance) {
		evidence["conclusion"] = "baseline_unstable"
		return Outcome{
			Status: "inconclusive", Summary: "基线响应不稳定，无法进行布尔差分",
			Detail: evidence, Evidence: evidenceJSON(evidence), MediaType: "application/json",
		}, nil
	}

	stableTrue := statusEqual(baseline1, true1) && statusEqual(baseline1, true2) &&
		withinTolerance(true1.Length, baseline1.Length, tolerance) &&
		withinTolerance(true2.Length, baseline1.Length, tolerance)
	falseDiff := func(item *Probe) bool {
		if item.Error != "" {
			return false
		}
		if item.StatusCode != baseline1.StatusCode {
			return true
		}
		return !withinTolerance(item.Length, baseline1.Length, tolerance*2)
	}
	stableFalse := falseDiff(false1) && falseDiff(false2)

	evidence["tolerance"] = tolerance
	evidence["true_similar"] = stableTrue
	evidence["false_different"] = stableFalse
	if stableTrue && stableFalse {
		evidence["conclusion"] = "boolean_differential"
		return Outcome{
			Status: "verified", Summary: "布尔差分成立：真条件返回基线页面，假条件显著偏离",
			Detail: evidence, Evidence: evidenceJSON(evidence), MediaType: "application/json",
		}, nil
	}
	evidence["conclusion"] = "no_differential"
	return Outcome{
		Status: "failed", Summary: "未观察到稳定的布尔差分",
		Detail: evidence, Evidence: evidenceJSON(evidence), MediaType: "application/json",
	}, nil
}

// originalParameterValue 读取参数当前值，缺失时使用中性值 1。
func originalParameterValue(rawURL, parameter string) string {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "1"
	}
	value := parsed.Query().Get(parameter)
	if value == "" {
		return "1"
	}
	return value
}
