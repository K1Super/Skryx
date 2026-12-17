package loop

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/google/uuid"

	"skryx/scanner/models"
)

const (
	// MinAttackSamples 是回放判定通过所需的最小攻击样本数。
	MinAttackSamples = 100
	// MinBusinessSamples 是回放判定通过所需的最小业务样本数。
	MinBusinessSamples = 500

	minAttackSamples   = MinAttackSamples
	minBusinessSamples = MinBusinessSamples

	thresholdBlockRate     = 0.95
	thresholdFalsePositive = 0.001
	replayWorkers          = 8
	maxImportSamples       = 2000
	maxSamplePathBytes     = 2048
	maxSampleBodyBytes     = 64 << 10
	replayBlockedSamples   = 10
)

var replayMethods = map[string]struct{}{
	"GET": {}, "HEAD": {}, "OPTIONS": {}, "POST": {}, "PUT": {}, "PATCH": {}, "DELETE": {},
}

// ReplayOptions 控制回放是否包含需确认的高危样本。
type ReplayOptions struct {
	ConfirmUnsafe bool
}

// Replay 对提案执行一次回放验证：攻击/业务样本只打 shield 数据面，按命中判定。
func (s *Service) Replay(ctx context.Context, proposalID string, options ReplayOptions) (*models.LoopReplayRun, error) {
	proposal, err := s.Get(ctx, proposalID)
	if err != nil {
		return nil, err
	}
	if proposal.Status != models.ProposalCompiled && proposal.Status != models.ProposalObserve {
		return nil, fmt.Errorf("%w: 只有 compiled/observe 状态可以回放", ErrConflict)
	}
	if strings.TrimSpace(s.replayBaseURL) == "" || strings.TrimSpace(s.replayToken) == "" {
		return nil, fmt.Errorf("%w: 回放目标未配置，请先确认 shield 数据面与管理令牌", ErrReplayNotReady)
	}
	site, err := s.repo.GetShieldSite(ctx, proposal.SiteID)
	if err != nil {
		return nil, err
	}
	hostname := verifiedHostname(site)
	if hostname == "" {
		return nil, fmt.Errorf("%w: 站点没有已验证域名，无法回放", ErrReplayNotReady)
	}

	attackSamples, err := s.attackSamples(ctx, proposal, site)
	if err != nil {
		return nil, err
	}
	businessSamples, err := s.businessSamples(ctx, site)
	if err != nil {
		return nil, err
	}
	included, skipped := filterReplaySamples(attackSamples, options.ConfirmUnsafe)

	run := &models.LoopReplayRun{
		ID: uuid.NewString(), ProposalID: proposal.ID, SiteID: site.ID,
		ProposalVersion: proposal.Version, Status: models.LoopReplayRunning,
		MinAttack: minAttackSamples, MinBusiness: minBusinessSamples,
		ThresholdBlock: thresholdBlockRate, ThresholdFP: thresholdFalsePositive,
		StartedAt: s.now().UTC(), Detail: map[string]interface{}{},
	}
	if err := s.repo.CreateLoopReplayRun(ctx, run); err != nil {
		return nil, err
	}

	attackValid, attackBlocked, attackPaths, attackErrors := s.runSamples(ctx, hostname, included)
	businessValid, businessBlocked, businessPaths, businessErrors := s.runSamples(ctx, hostname, businessSamples)

	run.AttackTotal = attackValid
	run.AttackBlocked = attackBlocked
	run.BusinessTotal = businessValid
	run.BusinessBlocked = businessBlocked
	run.BlockRate = replayRatio(attackBlocked, attackValid)
	run.FalsePositiveRate = replayRatio(businessBlocked, businessValid)
	run.Detail = map[string]interface{}{
		"hostname":                 hostname,
		"skipped_requires_confirm": skipped,
		"attack_errors":            attackErrors,
		"business_errors":          businessErrors,
		"attack_blocked_samples":   attackPaths,
		"business_blocked_samples": businessPaths,
		"proposal_rule_id":         proposal.RuleID,
	}
	run.Status = judgeReplay(run)
	if err := s.repo.UpdateLoopReplayRun(ctx, run); err != nil {
		return nil, err
	}
	return s.repo.GetLoopReplayRun(ctx, run.ID)
}

// CountSamples 返回站点样本计数，供控制台展示回放门槛达成情况。
func (s *Service) CountSamples(ctx context.Context, siteID, cwe string) (attack, business int, err error) {
	if _, err := uuid.Parse(strings.TrimSpace(siteID)); err != nil {
		return 0, 0, fmt.Errorf("%w: site_id 必须为 UUID", ErrInvalid)
	}
	attack, err = s.repo.CountReplaySamples(ctx, siteID, models.LoopSampleAttack, cwe)
	if err != nil {
		return 0, 0, err
	}
	business, err = s.repo.CountReplaySamples(ctx, siteID, models.LoopSampleBusiness, cwe)
	return attack, business, err
}

// ImportSamples 批量导入回放样本；手动样本默认不需要二次确认。
func (s *Service) ImportSamples(ctx context.Context, siteID string, inputs []models.LoopReplaySample) (int, error) {
	if _, err := uuid.Parse(strings.TrimSpace(siteID)); err != nil {
		return 0, fmt.Errorf("%w: site_id 必须为 UUID", ErrInvalid)
	}
	if _, err := s.repo.GetShieldSite(ctx, siteID); err != nil {
		return 0, err
	}
	if len(inputs) == 0 {
		return 0, fmt.Errorf("%w: 样本列表不能为空", ErrInvalid)
	}
	if len(inputs) > maxImportSamples {
		return 0, fmt.Errorf("%w: 单次最多导入 %d 条样本", ErrInvalid, maxImportSamples)
	}
	samples := make([]*models.LoopReplaySample, 0, len(inputs))
	for index := range inputs {
		sample, err := normalizeSample(siteID, &inputs[index])
		if err != nil {
			return 0, fmt.Errorf("%w: 第 %d 条样本: %v", ErrInvalid, index+1, err)
		}
		samples = append(samples, sample)
	}
	return s.repo.CreateReplaySamples(ctx, samples)
}

// ImportBusinessSamplesFromEvents 从最近通过事件抽取业务样本，弥补样本量不足。
func (s *Service) ImportBusinessSamplesFromEvents(ctx context.Context, siteID string, limit int) (int, error) {
	if _, err := uuid.Parse(strings.TrimSpace(siteID)); err != nil {
		return 0, fmt.Errorf("%w: site_id 必须为 UUID", ErrInvalid)
	}
	if _, err := s.repo.GetShieldSite(ctx, siteID); err != nil {
		return 0, err
	}
	if limit < 1 {
		limit = minBusinessSamples
	}
	if limit > maxImportSamples {
		limit = maxImportSamples
	}
	samples, err := s.repo.ListRecentShieldPassPaths(ctx, siteID, limit)
	if err != nil {
		return 0, err
	}
	return s.repo.CreateReplaySamples(ctx, samples)
}

// ListReplayRuns 返回提案的回放历史。
func (s *Service) ListReplayRuns(ctx context.Context, proposalID string, limit int) ([]*models.LoopReplayRun, error) {
	if _, err := uuid.Parse(strings.TrimSpace(proposalID)); err != nil {
		return nil, ErrNotFound
	}
	return s.repo.ListLoopReplayRuns(ctx, proposalID, limit)
}

// GetReplayRun 读取单条回放记录。
func (s *Service) GetReplayRun(ctx context.Context, id string) (*models.LoopReplayRun, error) {
	if _, err := uuid.Parse(strings.TrimSpace(id)); err != nil {
		return nil, ErrNotFound
	}
	return s.repo.GetLoopReplayRun(ctx, id)
}

// attackSamples 读取攻击样本；为空时从 finding 生成原始与变异请求并保存。
func (s *Service) attackSamples(ctx context.Context, proposal *models.LoopProposal, site *models.ShieldSite) ([]*models.LoopReplaySample, error) {
	samples, err := s.repo.ListReplaySamples(ctx, site.ID, models.LoopSampleAttack, proposal.CWE, minAttackSamples)
	if err != nil {
		return nil, err
	}
	if len(samples) > 0 {
		return samples, nil
	}
	finding, err := s.repo.GetVulnerability(ctx, proposal.FindingID)
	if err != nil {
		return nil, err
	}
	generated := samplesFromFinding(finding, site.ID)
	if len(generated) == 0 {
		return nil, fmt.Errorf("%w: 无法从发现生成攻击样本", ErrInvalid)
	}
	if _, err := s.repo.CreateReplaySamples(ctx, generated); err != nil {
		return nil, err
	}
	return s.repo.ListReplaySamples(ctx, site.ID, models.LoopSampleAttack, proposal.CWE, minAttackSamples)
}

// businessSamples 读取业务样本；不足时从近 7 天通过事件补充。
func (s *Service) businessSamples(ctx context.Context, site *models.ShieldSite) ([]*models.LoopReplaySample, error) {
	samples, err := s.repo.ListReplaySamples(ctx, site.ID, models.LoopSampleBusiness, "", minBusinessSamples)
	if err != nil {
		return nil, err
	}
	if len(samples) >= minBusinessSamples {
		return samples, nil
	}
	imported, err := s.repo.ListRecentShieldPassPaths(ctx, site.ID, minBusinessSamples)
	if err != nil {
		return nil, err
	}
	if len(imported) > 0 {
		if _, err := s.repo.CreateReplaySamples(ctx, imported); err != nil {
			return nil, err
		}
		return s.repo.ListReplaySamples(ctx, site.ID, models.LoopSampleBusiness, "", minBusinessSamples)
	}
	return samples, nil
}

// runSamples 并发执行回放；错误响应不计入分母，由调用方结合样本量判定。
func (s *Service) runSamples(ctx context.Context, hostname string, samples []*models.LoopReplaySample) (valid, blocked int, blockedPaths []string, failures int) {
	if len(samples) == 0 {
		return 0, 0, nil, 0
	}
	var mu sync.Mutex
	var wait sync.WaitGroup
	semaphore := make(chan struct{}, replayWorkers)
	for _, sample := range samples {
		sample := sample
		wait.Add(1)
		go func() {
			defer wait.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()
			hit, err := s.sendReplay(ctx, hostname, sample)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failures++
				return
			}
			valid++
			if hit {
				blocked++
				if len(blockedPaths) < replayBlockedSamples {
					blockedPaths = append(blockedPaths, sample.Method+" "+sample.Path)
				}
			}
		}()
	}
	wait.Wait()
	return valid, blocked, blockedPaths, failures
}

func (s *Service) sendReplay(ctx context.Context, hostname string, sample *models.LoopReplaySample) (bool, error) {
	method := normalizeReplayMethod(sample.Method)
	var body io.Reader
	if sample.Body != "" {
		body = strings.NewReader(sample.Body)
	}
	request, err := http.NewRequestWithContext(ctx, method, s.replayBaseURL+sample.Path, body)
	if err != nil {
		return false, err
	}
	request.Host = hostname
	request.Header.Set("X-Skryx-Replay", s.replayToken)
	request.Header.Set("User-Agent", "Skryx-Replayer/1.0")
	request.Header.Set("Accept", "*/*")
	for key, value := range sample.Headers {
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "", "host", "x-skryx-replay", "content-length":
			continue
		}
		request.Header.Set(key, value)
	}
	if body != nil && request.Header.Get("Content-Type") == "" {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	response, err := s.client.Do(request)
	if err != nil {
		return false, err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<16))
	switch response.StatusCode {
	case http.StatusForbidden:
		return true, nil
	case http.StatusNoContent, http.StatusOK:
		return false, nil
	default:
		return false, fmt.Errorf("回放响应状态码 %d", response.StatusCode)
	}
}

// samplesFromFinding 生成 finding 原始请求与固定变异，作为攻击样本初始集。
func samplesFromFinding(finding *models.Vulnerability, siteID string) []*models.LoopReplaySample {
	method := normalizeReplayMethod(finding.Method)
	basePath := findingSamplePath(finding.URL)
	body := ""
	if method == "POST" || method == "PUT" || method == "PATCH" {
		body = formBody(finding.Parameter, finding.Payload)
	}
	samples := []*models.LoopReplaySample{{
		ID: uuid.NewString(), SiteID: siteID, Kind: models.LoopSampleAttack,
		CWE: normalizeCWELabel(finding.CWE, finding.CWEID), Method: method, Path: basePath,
		Body: body, Source: "finding",
	}}
	parameter := strings.TrimSpace(finding.Parameter)
	if parameter == "" || strings.TrimSpace(finding.Payload) == "" {
		return samples
	}
	for _, variant := range []string{finding.Payload, strings.ToUpper(finding.Payload), finding.Payload + " "} {
		if body != "" {
			continue
		}
		path := variantPath(basePath, parameter, variant)
		if path == "" || path == basePath {
			continue
		}
		samples = append(samples, &models.LoopReplaySample{
			ID: uuid.NewString(), SiteID: siteID, Kind: models.LoopSampleAttack,
			CWE: normalizeCWELabel(finding.CWE, finding.CWEID), Method: method, Path: path,
			Source: "finding",
		})
	}
	return samples
}

func normalizeSample(siteID string, input *models.LoopReplaySample) (*models.LoopReplaySample, error) {
	kind := strings.ToLower(strings.TrimSpace(input.Kind))
	if kind != models.LoopSampleAttack && kind != models.LoopSampleBusiness {
		return nil, fmt.Errorf("kind 仅支持 attack 或 business")
	}
	method := normalizeReplayMethod(input.Method)
	path := strings.TrimSpace(input.Path)
	if !strings.HasPrefix(path, "/") || len(path) > maxSamplePathBytes {
		return nil, fmt.Errorf("path 必须以 / 开头且不超过 %d 字节", maxSamplePathBytes)
	}
	if strings.ContainsAny(path, "\r\n") {
		return nil, fmt.Errorf("path 不能包含换行")
	}
	if len(input.Body) > maxSampleBodyBytes {
		return nil, fmt.Errorf("body 不能超过 %d 字节", maxSampleBodyBytes)
	}
	headers := make(map[string]string, len(input.Headers))
	for key, value := range input.Headers {
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "", "host", "x-skryx-replay", "content-length":
			continue
		}
		if len(key) > 128 || len(value) > 1024 || strings.ContainsAny(key+value, "\r\n") {
			return nil, fmt.Errorf("header %q 不合法", key)
		}
		headers[key] = value
	}
	cwe := strings.TrimSpace(input.CWE)
	if cwe != "" {
		_, label, ok := normalizeCWE(cwe)
		if !ok {
			return nil, fmt.Errorf("cwe 不合法")
		}
		cwe = label
	}
	return &models.LoopReplaySample{
		ID: uuid.NewString(), SiteID: siteID, Kind: kind, CWE: cwe, Method: method, Path: path,
		Headers: headers, Body: input.Body, Source: "manual", RequiresConfirm: input.RequiresConfirm,
	}, nil
}

func filterReplaySamples(samples []*models.LoopReplaySample, confirmUnsafe bool) ([]*models.LoopReplaySample, int) {
	included := make([]*models.LoopReplaySample, 0, len(samples))
	skipped := 0
	for _, sample := range samples {
		if sample.RequiresConfirm && !confirmUnsafe {
			skipped++
			continue
		}
		included = append(included, sample)
	}
	return included, skipped
}

func judgeReplay(run *models.LoopReplayRun) string {
	if run.AttackTotal < run.MinAttack || run.BusinessTotal < run.MinBusiness {
		return models.LoopReplayInconclusive
	}
	if run.BlockRate >= run.ThresholdBlock && run.FalsePositiveRate <= run.ThresholdFP {
		return models.LoopReplayPassed
	}
	return models.LoopReplayFailed
}

func replayRatio(blocked, total int) float64 {
	if total <= 0 {
		return 0
	}
	return float64(blocked) / float64(total)
}

func verifiedHostname(site *models.ShieldSite) string {
	for _, hostname := range site.Hostnames {
		if hostname.Verified() {
			return hostname.Hostname
		}
	}
	return ""
}

func normalizeReplayMethod(value string) string {
	method := strings.ToUpper(strings.TrimSpace(value))
	if method == "" {
		return http.MethodGet
	}
	if _, ok := replayMethods[method]; ok {
		return method
	}
	return http.MethodGet
}

func normalizeCWELabel(values ...string) string {
	for _, value := range values {
		if _, label, ok := normalizeCWE(value); ok {
			return label
		}
	}
	return ""
}

// findingSamplePath 保留 finding URL 的路径与查询串，作为回放路径。
func findingSamplePath(rawURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "/"
	}
	path := parsed.EscapedPath()
	if path == "" {
		path = "/"
	}
	if parsed.RawQuery != "" {
		path += "?" + parsed.RawQuery
	}
	if !strings.HasPrefix(path, "/") || len(path) > maxSamplePathBytes {
		return "/"
	}
	return path
}

// variantPath 把 payload 写入指定参数，用于生成变异攻击样本。
func variantPath(basePath, parameter, payload string) string {
	parsed, err := url.Parse(basePath)
	if err != nil {
		return ""
	}
	values := parsed.Query()
	values.Set(parameter, payload)
	candidate := parsed.EscapedPath() + "?" + values.Encode()
	if len(candidate) > maxSamplePathBytes {
		return ""
	}
	return candidate
}

func formBody(parameter, payload string) string {
	if strings.TrimSpace(parameter) == "" || strings.TrimSpace(payload) == "" {
		return ""
	}
	values := url.Values{}
	values.Set(parameter, payload)
	return values.Encode()
}
