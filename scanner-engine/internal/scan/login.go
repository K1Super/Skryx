package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"skryx/scanner/models"
)

// 登录流程限制：固定步骤、共享 Cookie 会话，不允许脚本或跨主机重定向。
const (
	maxLoginSteps         = 10
	maxLoginBodyBytes     = 64 << 10
	maxLoginHeaders       = 30
	maxLoginHeaderValue   = 4096
	maxLoginExtracts      = 10
	maxLoginRegexLength   = 512
	maxLoginURLLength     = 2048
	maxLoginResponseBytes = 256 << 10
	maxLoginConfigBytes   = 64 << 10
	maxLoginSuccessText   = 512
	loginRequestTimeout   = 30 * time.Second
	loginTotalTimeoutMin  = 30 * time.Second
	loginTotalTimeoutMax  = 2 * time.Minute
	loginRedirectMax      = 3
)

var loginVariablePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

var loginTemplatePattern = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}`)

var loginForbiddenHeaders = map[string]struct{}{
	"host": {}, "connection": {}, "content-length": {}, "transfer-encoding": {},
	"upgrade": {}, "te": {}, "trailer": {}, "proxy-authorization": {},
}

// LoginRunner 执行任务级登录流程，返回需要注入爬虫与检测器的会话请求头。
type LoginRunner interface {
	Run(ctx context.Context, target string, cfg *models.ScanLogin, proxyURL string, timeoutSeconds int) (map[string]string, error)
}

type loginRunner struct{}

func (loginRunner) Run(ctx context.Context, target string, cfg *models.ScanLogin, proxyURL string, timeoutSeconds int) (map[string]string, error) {
	return runLogin(ctx, target, cfg, proxyURL, timeoutSeconds)
}

// parseScanLogin 严格解析 login 配置，未知字段直接拒绝，避免配置被静默忽略。
func parseScanLogin(raw interface{}) (*models.ScanLogin, error) {
	if raw == nil {
		return nil, nil
	}
	var data []byte
	switch value := raw.(type) {
	case string:
		if strings.TrimSpace(value) == "" {
			return nil, nil
		}
		data = []byte(value)
	default:
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, errors.New("login 必须是对象")
		}
		data = encoded
	}
	if len(data) > maxLoginConfigBytes {
		return nil, fmt.Errorf("login 配置不能超过 %d 字节", maxLoginConfigBytes)
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var cfg models.ScanLogin
	if err := decoder.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("login 配置不合法: %v", err)
	}
	var extra interface{}
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("login 配置包含多余内容")
	}
	if len(cfg.Steps) == 0 {
		return nil, nil
	}
	if err := validateScanLogin(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func validateScanLogin(cfg *models.ScanLogin) error {
	if len(cfg.Steps) == 0 {
		return errors.New("登录流程至少需要一个步骤")
	}
	if len(cfg.Steps) > maxLoginSteps {
		return fmt.Errorf("登录流程最多 %d 个步骤", maxLoginSteps)
	}
	if cfg.SuccessStatus != 0 && (cfg.SuccessStatus < 100 || cfg.SuccessStatus > 599) {
		return errors.New("登录成功状态码必须在 100-599 之间")
	}
	if len(cfg.SuccessContains) > maxLoginSuccessText {
		return fmt.Errorf("登录成功标识不能超过 %d 字节", maxLoginSuccessText)
	}
	for index, step := range cfg.Steps {
		if err := validateLoginStep(step, index+1); err != nil {
			return err
		}
	}
	return nil
}

func validateLoginStep(step models.ScanLoginStep, index int) error {
	prefix := fmt.Sprintf("登录第 %d 步", index)
	rawURL := strings.TrimSpace(step.URL)
	if rawURL == "" || len(rawURL) > maxLoginURLLength {
		return fmt.Errorf("%s URL 为空或过长", prefix)
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("%s URL 不合法", prefix)
	}
	if parsed.Fragment != "" || parsed.User != nil {
		return fmt.Errorf("%s URL 不能包含片段或用户信息", prefix)
	}
	if parsed.IsAbs() {
		if parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" {
			return fmt.Errorf("%s URL 仅支持 http/https", prefix)
		}
	} else if !strings.HasPrefix(parsed.Path, "/") {
		return fmt.Errorf("%s URL 必须以 / 开头", prefix)
	}

	method := strings.ToUpper(strings.TrimSpace(step.Method))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodPost {
		return fmt.Errorf("%s 仅支持 GET/POST", prefix)
	}
	if method == http.MethodGet && strings.TrimSpace(step.Body) != "" {
		return fmt.Errorf("%s GET 请求不能带正文", prefix)
	}
	if len(step.Body) > maxLoginBodyBytes {
		return fmt.Errorf("%s 正文不能超过 %d 字节", prefix, maxLoginBodyBytes)
	}

	if len(step.Headers) > maxLoginHeaders {
		return fmt.Errorf("%s 请求头不能超过 %d 个", prefix, maxLoginHeaders)
	}
	for key, value := range step.Headers {
		if !headerNamePattern.MatchString(key) {
			return fmt.Errorf("%s 请求头名称不合法: %s", prefix, key)
		}
		if _, forbidden := loginForbiddenHeaders[strings.ToLower(key)]; forbidden {
			return fmt.Errorf("%s 不允许设置请求头 %s", prefix, key)
		}
		if len(value) > maxLoginHeaderValue || hasHeaderControlChars(value) {
			return fmt.Errorf("%s 请求头 %s 的值不合法", prefix, key)
		}
	}

	if len(step.Extract) > maxLoginExtracts {
		return fmt.Errorf("%s 提取项不能超过 %d 个", prefix, maxLoginExtracts)
	}
	for _, extract := range step.Extract {
		if !loginVariablePattern.MatchString(extract.Name) {
			return fmt.Errorf("%s 提取变量名不合法: %s", prefix, extract.Name)
		}
		if extract.Regex == "" || len(extract.Regex) > maxLoginRegexLength {
			return fmt.Errorf("%s 提取正则为空或过长", prefix)
		}
		if _, err := regexp.Compile(extract.Regex); err != nil {
			return fmt.Errorf("%s 提取正则不合法", prefix)
		}
	}
	return nil
}

// runLogin 通过任务出站代理执行登录，缺少代理时拒绝，避免绕过授权层。
func runLogin(ctx context.Context, target string, cfg *models.ScanLogin, proxyURL string, timeoutSeconds int) (map[string]string, error) {
	if cfg == nil || len(cfg.Steps) == 0 {
		return nil, nil
	}
	proxyURL = strings.TrimSpace(proxyURL)
	if proxyURL == "" {
		return nil, errors.New("登录流程缺少出站代理，拒绝执行")
	}
	client, err := newLoginClient(proxyURL)
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(timeoutSeconds) * time.Second * time.Duration(len(cfg.Steps))
	if timeout < loginTotalTimeoutMin {
		timeout = loginTotalTimeoutMin
	}
	if timeout > loginTotalTimeoutMax {
		timeout = loginTotalTimeoutMax
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return runLoginSteps(runCtx, client, target, cfg)
}

func newLoginClient(proxyURL string) (*http.Client, error) {
	parsed, err := url.Parse(proxyURL)
	if err != nil || parsed.Host == "" {
		return nil, errors.New("出站代理地址不合法")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(parsed)
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("创建登录会话失败: %w", err)
	}
	return &http.Client{Transport: transport, Jar: jar, Timeout: loginRequestTimeout}, nil
}

// runLoginSteps 是登录流程核心，测试可注入带 Jar 的客户端直接执行。
func runLoginSteps(ctx context.Context, client *http.Client, target string, cfg *models.ScanLogin) (map[string]string, error) {
	base, err := url.Parse(strings.TrimSpace(target))
	if err != nil || base.Host == "" || (base.Scheme != "http" && base.Scheme != "https") {
		return nil, errors.New("登录目标 URL 不合法")
	}
	if client.Jar == nil {
		jar, err := cookiejar.New(nil)
		if err != nil {
			return nil, fmt.Errorf("创建登录会话失败: %w", err)
		}
		client.Jar = jar
	}
	origin := originKey(base)
	client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if len(via) >= loginRedirectMax {
			return errors.New("登录流程重定向次数过多")
		}
		if originKey(request.URL) != origin {
			return errors.New("登录流程重定向到非授权主机")
		}
		return nil
	}

	variables := map[string]string{}
	cookies := map[string]string{}
	// 逐跳记录 Set-Cookie，覆盖重定向中间响应，最终注入爬虫与检测器。
	transport := client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	client.Transport = &cookieRecordingTransport{base: transport, cookies: cookies}
	lastStatus := 0
	var lastBody []byte

	for index, step := range cfg.Steps {
		stepLabel := fmt.Sprintf("登录第 %d 步", index+1)
		renderedURL, err := renderLoginTemplate(step.URL, variables)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", stepLabel, err)
		}
		stepURL, err := resolveLoginURL(base, renderedURL)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", stepLabel, err)
		}
		method := strings.ToUpper(strings.TrimSpace(step.Method))
		if method == "" {
			method = http.MethodGet
		}
		var body io.Reader
		if strings.TrimSpace(step.Body) != "" {
			renderedBody, err := renderLoginTemplate(step.Body, variables)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", stepLabel, err)
			}
			body = strings.NewReader(renderedBody)
		}
		request, err := http.NewRequestWithContext(ctx, method, stepURL.String(), body)
		if err != nil {
			return nil, fmt.Errorf("%s: 构造请求失败", stepLabel)
		}
		for key, value := range step.Headers {
			renderedValue, err := renderLoginTemplate(value, variables)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", stepLabel, err)
			}
			request.Header.Set(key, renderedValue)
		}
		if body != nil && request.Header.Get("Content-Type") == "" {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}

		response, err := client.Do(request)
		if err != nil {
			return nil, fmt.Errorf("%s请求失败: %w", stepLabel, err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, maxLoginResponseBytes))
		_ = response.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("%s读取响应失败: %w", stepLabel, readErr)
		}
		for _, extract := range step.Extract {
			pattern, err := regexp.Compile(extract.Regex)
			if err != nil {
				return nil, fmt.Errorf("%s提取正则不合法", stepLabel)
			}
			match := pattern.FindStringSubmatch(string(payload))
			if match == nil {
				return nil, fmt.Errorf("%s未匹配到变量 %s", stepLabel, extract.Name)
			}
			if len(match) > 1 {
				variables[extract.Name] = match[1]
			} else {
				variables[extract.Name] = match[0]
			}
		}
		lastStatus = response.StatusCode
		lastBody = payload
	}

	if cfg.SuccessStatus > 0 && lastStatus != cfg.SuccessStatus {
		return nil, fmt.Errorf("登录最终状态码期望 %d，实际 %d", cfg.SuccessStatus, lastStatus)
	}
	if cfg.SuccessContains != "" && !bytes.Contains(lastBody, []byte(cfg.SuccessContains)) {
		return nil, errors.New("登录成功标识未出现在最终响应中")
	}
	if cfg.SuccessStatus == 0 && cfg.SuccessContains == "" && lastStatus >= http.StatusBadRequest {
		return nil, fmt.Errorf("登录最终状态码为 %d", lastStatus)
	}

	headers := map[string]string{}
	if cookieHeader := formatLoginCookies(cookies); cookieHeader != "" {
		headers["Cookie"] = cookieHeader
	}
	return headers, nil
}

func resolveLoginURL(base *url.URL, raw string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("登录步骤 URL 不合法")
	}
	if parsed.Fragment != "" || parsed.User != nil {
		return nil, errors.New("登录步骤 URL 不能包含片段或用户信息")
	}
	if parsed.IsAbs() {
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return nil, errors.New("登录步骤 URL 仅支持 http/https")
		}
		if originKey(parsed) != originKey(base) {
			return nil, fmt.Errorf("登录步骤目标 %s 不在授权主机内", parsed.Host)
		}
		return parsed, nil
	}
	if !strings.HasPrefix(parsed.Path, "/") {
		return nil, errors.New("登录步骤 URL 必须以 / 开头")
	}
	return &url.URL{
		Scheme: base.Scheme, Host: base.Host,
		Path: parsed.Path, RawPath: parsed.RawPath, RawQuery: parsed.RawQuery,
	}, nil
}

func renderLoginTemplate(text string, variables map[string]string) (string, error) {
	if !strings.Contains(text, "{{") {
		return text, nil
	}
	var renderErr error
	rendered := loginTemplatePattern.ReplaceAllStringFunc(text, func(match string) string {
		if renderErr != nil {
			return match
		}
		parts := loginTemplatePattern.FindStringSubmatch(match)
		value, ok := variables[parts[1]]
		if !ok {
			renderErr = fmt.Errorf("未定义的变量 {{%s}}", parts[1])
			return match
		}
		return value
	})
	if renderErr != nil {
		return "", renderErr
	}
	return rendered, nil
}

func originKey(parsed *url.URL) string {
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return scheme + "://" + host + ":" + port
}

// cookieRecordingTransport 在每一跳响应上记录 Set-Cookie，避免重定向中间响应丢失会话。
type cookieRecordingTransport struct {
	base    http.RoundTripper
	cookies map[string]string
}

func (t *cookieRecordingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.base.RoundTrip(request)
	if response != nil {
		recordLoginCookies(t.cookies, response)
	}
	return response, err
}

func recordLoginCookies(cookies map[string]string, response *http.Response) {
	now := time.Now()
	for _, cookie := range response.Cookies() {
		if cookie.MaxAge < 0 || (!cookie.Expires.IsZero() && cookie.Expires.Before(now)) {
			delete(cookies, cookie.Name)
			continue
		}
		if cookie.Value == "" {
			delete(cookies, cookie.Name)
			continue
		}
		cookies[cookie.Name] = cookie.Value
	}
}

func formatLoginCookies(cookies map[string]string) string {
	if len(cookies) == 0 {
		return ""
	}
	names := make([]string, 0, len(cookies))
	for name := range cookies {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, name+"="+cookies[name])
	}
	return strings.Join(parts, "; ")
}

// mergeScanHeaders 把登录会话合并进任务请求头；会话 Cookie 覆盖同名旧值。
func mergeScanHeaders(base, session map[string]string) map[string]string {
	if len(session) == 0 {
		return base
	}
	out := make(map[string]string, len(base)+len(session))
	for key, value := range base {
		out[key] = value
	}
	for key, value := range session {
		if strings.EqualFold(key, "Cookie") {
			if existing := out["Cookie"]; existing != "" {
				out["Cookie"] = existing + "; " + value
				continue
			}
		}
		out[key] = value
	}
	return out
}
