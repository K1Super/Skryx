package shield

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"golang.org/x/time/rate"

	"skryx/scanner/models"
)

const defaultRequestBodyLimit = 1 << 20

var errRequestBodyTooLarge = errors.New("请求正文超过站点上限")

type route struct {
	config   models.ShieldRoute
	upstream *url.URL
	proxy    *httputil.ReverseProxy
	limiter  *rate.Limiter
	waf      *wafEngine
	wafErr   error
}

type requestInfoKey struct{}

type requestInfo struct {
	originalHost string
	proto        string
	clientIP     string
	requestID    string
	started      time.Time
	failed       atomic.Bool
	tx           types.Transaction
	wafBlocked   bool
}

type wafCacheEntry struct {
	engine *wafEngine
	err    error
}

// Proxy 按 Host 路由到站点上游，并执行头部重写、限额、WAF 与事件记录。
type Proxy struct {
	routes    atomic.Pointer[map[string]*route]
	transport http.RoundTripper
	events    *EventWriter
	metrics   *Metrics
	log       *zap.Logger
	now       func() time.Time

	// replayToken 与控制面共享，用于识别回放仿真请求；空值表示拒绝一切回放头。
	replayToken string

	wafMu    sync.Mutex
	wafCache map[string]wafCacheEntry
}

func NewProxy(events *EventWriter, log *zap.Logger) *Proxy {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConns = 256
	transport.MaxIdleConnsPerHost = 64
	transport.IdleConnTimeout = 90 * time.Second
	transport.TLSHandshakeTimeout = 10 * time.Second
	transport.ResponseHeaderTimeout = 30 * time.Second
	transport.ExpectContinueTimeout = time.Second
	transport.ForceAttemptHTTP2 = true
	empty := map[string]*route{}
	proxy := &Proxy{
		transport: transport, events: events, log: log, now: time.Now,
		wafCache: map[string]wafCacheEntry{},
	}
	proxy.routes.Store(&empty)
	return proxy
}

// SetRoutes 原子替换运行时路由；非法配置跳过并告警，不影响其他站点。
func (p *Proxy) SetRoutes(configs []*models.ShieldRoute) int {
	previous := p.routes.Load()
	next := make(map[string]*route, len(configs))
	usedWAF := map[string]struct{}{}
	for _, config := range configs {
		hostname, err := NormalizeHostname(config.Hostname)
		if err != nil {
			p.log.Warn("跳过非法域名路由", zap.String("hostname", config.Hostname), zap.Error(err))
			continue
		}
		upstreamURL, err := NormalizeUpstream(config.UpstreamURL)
		if err != nil {
			p.log.Warn("跳过非法上游地址", zap.String("site", config.SiteName), zap.Error(err))
			continue
		}
		upstream, err := url.Parse(upstreamURL)
		if err != nil {
			continue
		}
		item := &route{config: *config, upstream: upstream}
		if config.RateLimitPerSecond > 0 {
			item.limiter = rate.NewLimiter(rate.Limit(config.RateLimitPerSecond), config.RateLimitPerSecond)
		}
		patchLines, patchKey := patchRules(config.Patches)
		if config.PolicyID != "" {
			key := wafCacheKey(config, patchKey)
			usedWAF[key] = struct{}{}
			item.waf, item.wafErr = p.getWAF(config, patchLines, key)
			if item.wafErr != nil {
				// 规则自检失败时回滚同模式的旧实例，避免新配置把站点打成不可用。
				if old := (*previous)[hostname]; old != nil && old.waf != nil && old.config.Mode == config.Mode {
					item.waf = old.waf
					item.wafErr = nil
					p.log.Warn("WAF 重建失败，回滚旧实例",
						zap.String("site", config.SiteName), zap.String("mode", config.Mode),
						zap.Error(err))
				} else {
					p.log.Warn("站点 WAF 不可用",
						zap.String("site", config.SiteName), zap.String("mode", config.Mode),
						zap.String("fail_mode", config.FailMode), zap.Error(item.wafErr))
				}
			}
		}
		item.proxy = p.newReverseProxy(item)
		next[hostname] = item
	}
	p.pruneWAFCache(usedWAF)
	p.routes.Store(&next)
	return len(next)
}

func (p *Proxy) getWAF(config *models.ShieldRoute, patches []string, key string) (*wafEngine, error) {
	p.wafMu.Lock()
	defer p.wafMu.Unlock()
	if cached, ok := p.wafCache[key]; ok {
		return cached.engine, cached.err
	}
	engine, err := buildWAF(wafBuildConfig{
		PolicyID:          config.PolicyID,
		Mode:              config.Mode,
		ParanoiaLevel:     config.ParanoiaLevel,
		InboundThreshold:  config.InboundThreshold,
		OutboundThreshold: config.OutboundThreshold,
		RequestBodyLimit:  config.RequestBodyLimit,
		ResponseBodyLimit: config.ResponseBodyLimit,
		ResponseCheck:     config.ResponseCheck,
		RuleExclusions:    config.RuleExclusions,
		PolicyVersion:     config.PolicyVersion,
		VirtualPatches:    patches,
	})
	p.wafCache[key] = wafCacheEntry{engine: engine, err: err}
	return engine, err
}

func (p *Proxy) pruneWAFCache(used map[string]struct{}) {
	p.wafMu.Lock()
	defer p.wafMu.Unlock()
	for key := range p.wafCache {
		if _, ok := used[key]; !ok {
			delete(p.wafCache, key)
		}
	}
}

func wafCacheKey(config *models.ShieldRoute, patchKey string) string {
	return fmt.Sprintf("%s|%s|%d|%d|%d|%d|%t|%s|%d|%s|%s",
		config.PolicyID, config.Mode, config.ParanoiaLevel, config.InboundThreshold,
		config.OutboundThreshold, config.RequestBodyLimit, config.ResponseCheck,
		strings.Join(config.RuleExclusions, ","), config.PolicyVersion, crsVersion, patchKey)
}

// patchRules 把闭环补丁转换为 SecLang 行；observe 状态改写为只记录动作，
// 保证观察期不改变线上阻断行为。签名纳入 WAF 缓存键，状态或文本变化会触发重建。
func patchRules(patches []models.ShieldPatch) ([]string, string) {
	if len(patches) == 0 {
		return nil, ""
	}
	hash := sha256.New()
	lines := make([]string, 0, len(patches))
	for _, patch := range patches {
		text := strings.TrimSpace(patch.RuleText)
		if text == "" {
			continue
		}
		if patch.Status == models.ProposalObserve {
			text = strings.Replace(text, "deny,status:403,log", "pass,log", 1)
		}
		lines = append(lines, text)
		_, _ = fmt.Fprintf(hash, "%s|%d|%s|%s\n", patch.ProposalID, patch.RuleID, patch.Status, text)
	}
	if len(lines) == 0 {
		return nil, ""
	}
	return lines, hex.EncodeToString(hash.Sum(nil))[:16]
}

// RouteCount 返回当前生效的域名路由数量。
func (p *Proxy) RouteCount() int {
	routes := p.routes.Load()
	if routes == nil {
		return 0
	}
	return len(*routes)
}

// TLSMode 返回已生效域名的 TLS 模式；未命中表示域名未验证或站点已停用。
// SNI 严格路由与 HTTP 跳转都以该快照为准，避免未验证域名获得证书。
func (p *Proxy) TLSMode(hostname string) (string, bool) {
	routes := p.routes.Load()
	if routes == nil {
		return "", false
	}
	item, ok := (*routes)[hostname]
	if !ok || item == nil {
		return "", false
	}
	mode := item.config.TLSMode
	if mode == "" {
		mode = "off"
	}
	return mode, true
}

// SetMetrics 注入指标注册表；必须在开始服务前调用。
func (p *Proxy) SetMetrics(metrics *Metrics) { p.metrics = metrics }

// SetReplayToken 注入与控制面共享的回放令牌；空值表示拒绝一切回放仿真请求。
func (p *Proxy) SetReplayToken(token string) { p.replayToken = strings.TrimSpace(token) }

// Close 关闭上游空闲连接。
func (p *Proxy) Close() {
	if transport, ok := p.transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		http.Error(w, "不支持的代理方法", http.StatusMethodNotAllowed)
		return
	}
	// 回放仿真请求只做 WAF 判定，不转发上游、不计限速、不写事件。
	if replayHeader := strings.TrimSpace(r.Header.Get("X-Skryx-Replay")); replayHeader != "" {
		p.serveReplay(w, r, replayHeader)
		return
	}
	host := requestHostname(r.Host)
	routes := p.routes.Load()
	item := (*routes)[host]
	if item == nil {
		writeProxyError(w, http.StatusMisdirectedRequest, "unknown_host", "未配置的 Host", "")
		return
	}
	requestID := uuid.NewString()
	w.Header().Set("X-Request-ID", requestID)
	clientIP := clientIPFromRemoteAddr(r.RemoteAddr)
	info := &requestInfo{
		originalHost: r.Host,
		proto:        requestScheme(r),
		clientIP:     clientIP,
		requestID:    requestID,
	}
	started := p.now()
	info.started = started

	if item.limiter != nil && !item.limiter.Allow() {
		p.record(item, r, info, started, http.StatusTooManyRequests, 0, "rate_limited", map[string]interface{}{
			"reason": "rate_limit",
		})
		writeProxyError(w, http.StatusTooManyRequests, "rate_limited", "请求速率超过站点限制", requestID)
		return
	}

	limit := item.config.RequestBodyLimit
	if limit < 1024 {
		limit = defaultRequestBodyLimit
	}
	bodyBytes, err := readRequestBody(r.Body, limit)
	if err != nil {
		p.record(item, r, info, started, http.StatusRequestEntityTooLarge, 0, "blocked", map[string]interface{}{
			"reason": "request_too_large",
		})
		writeProxyError(w, http.StatusRequestEntityTooLarge, "request_too_large", "请求正文超过站点上限", requestID)
		return
	}
	if r.Body != nil {
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	}
	r.ContentLength = int64(len(bodyBytes))
	r = r.WithContext(context.WithValue(r.Context(), requestInfoKey{}, info))

	if isWebSocketUpgrade(r) {
		item.proxy.ServeHTTP(w, r)
		p.record(item, r, info, started, http.StatusSwitchingProtocols, 0, "pass", map[string]interface{}{
			"upgrade": "websocket",
		})
		return
	}

	if item.wafErr != nil {
		p.record(item, r, info, started, http.StatusServiceUnavailable, 0, "error", map[string]interface{}{
			"reason": "waf_unavailable", "error": item.wafErr.Error(),
		})
		info.failed.Store(true)
		if item.config.Mode == "block" && item.config.FailMode == "closed" {
			writeProxyError(w, http.StatusServiceUnavailable, "waf_unavailable", "防护引擎不可用", requestID)
			return
		}
	} else if item.waf != nil {
		tx, interruption, err := item.waf.begin(r, bodyBytes, clientIP)
		if err != nil {
			p.record(item, r, info, started, http.StatusServiceUnavailable, 0, "error", map[string]interface{}{
				"reason": "waf_error", "error": err.Error(),
			})
			info.failed.Store(true)
			if item.config.Mode == "block" && item.config.FailMode == "closed" {
				writeProxyError(w, http.StatusServiceUnavailable, "waf_error", "防护引擎处理失败", requestID)
				return
			}
		} else if interruption != nil && item.config.Mode == "block" {
			outcome := item.waf.finish(tx)
			p.recordOutcome(item, r, info, started, http.StatusForbidden, 0, "blocked", outcome, map[string]interface{}{
				"reason": "waf_interruption",
			})
			writeProxyError(w, http.StatusForbidden, "blocked_by_waf", "请求被防护策略阻断", requestID)
			return
		} else {
			info.tx = tx
		}
	}

	recorder := &responseRecorder{ResponseWriter: w}
	item.proxy.ServeHTTP(recorder, r)
	var outcome *wafOutcome
	if info.tx != nil {
		finished := item.waf.finish(info.tx)
		info.tx = nil
		outcome = &finished
	}
	if info.failed.Load() {
		return
	}
	status := recorder.status
	if status == 0 {
		status = http.StatusOK
	}
	if outcome != nil {
		action := "pass"
		if item.config.Mode == "block" && (outcome.Interrupted || info.wafBlocked) {
			action = "blocked"
		} else if len(outcome.Rules) > 0 {
			action = "detected"
		}
		p.recordOutcome(item, r, info, started, status, recorder.bytes, action, *outcome, map[string]interface{}{
			"status": status,
		})
		return
	}
	p.record(item, r, info, started, status, recorder.bytes, "pass", map[string]interface{}{
		"status": status,
	})
}

// serveReplay 在回放仿真模式下只执行 WAF 判定：
// 命中任意规则即返回 403，否则 204；请求从不转发上游，也不写入防护事件。
func (p *Proxy) serveReplay(w http.ResponseWriter, r *http.Request, token string) {
	if p.replayToken == "" || subtle.ConstantTimeCompare([]byte(token), []byte(p.replayToken)) != 1 {
		writeProxyError(w, http.StatusBadRequest, "replay_unauthorized", "回放令牌不匹配，拒绝仿真请求", "")
		return
	}
	item := (*p.routes.Load())[requestHostname(r.Host)]
	if item == nil {
		writeProxyError(w, http.StatusMisdirectedRequest, "unknown_host", "未配置的 Host", "")
		return
	}
	if item.waf == nil || item.wafErr != nil {
		writeProxyError(w, http.StatusServiceUnavailable, "waf_unavailable", "站点 WAF 不可用，无法回放", "")
		return
	}
	limit := item.config.RequestBodyLimit
	if limit < 1024 {
		limit = defaultRequestBodyLimit
	}
	body, err := readRequestBody(r.Body, limit)
	if err != nil {
		writeProxyError(w, http.StatusRequestEntityTooLarge, "request_too_large", "回放请求正文超过站点上限", "")
		return
	}
	tx, interruption, err := item.waf.begin(r, body, "127.0.0.1")
	if err != nil {
		writeProxyError(w, http.StatusServiceUnavailable, "waf_error", "回放规则检查失败", "")
		return
	}
	outcome := item.waf.finish(tx)
	blocked := interruption != nil || outcome.WouldBlock
	if !blocked {
		// 观察态虚拟补丁以 pass 注入，命中补丁同样视为仿真阻断。
		for _, rule := range outcome.Rules {
			if rule.RuleID >= 990100 && rule.RuleID <= 990989 {
				blocked = true
				break
			}
		}
	}
	if !blocked {
		w.Header().Set("X-Skryx-Verdict", "pass")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	rules := outcome.Rules
	if len(rules) > 10 {
		rules = rules[:10]
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Skryx-Verdict", "block")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"replay": "blocked", "rules": rules})
}

func (p *Proxy) newReverseProxy(item *route) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport:     p.transport,
		FlushInterval: 100 * time.Millisecond,
		Director: func(request *http.Request) {
			info, _ := request.Context().Value(requestInfoKey{}).(*requestInfo)
			originalHost := request.Host
			requestID := ""
			clientIP := ""
			proto := "http"
			if info != nil {
				originalHost = info.originalHost
				requestID = info.requestID
				clientIP = info.clientIP
				proto = info.proto
			}
			request.URL.Scheme = item.upstream.Scheme
			request.URL.Host = item.upstream.Host
			request.URL.Path, request.URL.RawPath = joinURLPath(item.upstream, request.URL)
			request.Host = item.upstream.Host

			for _, name := range []string{
				"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto",
				"X-Original-URL", "X-Rewrite-URL", "X-Real-IP",
			} {
				request.Header.Del(name)
			}
			request.Header.Set("X-Forwarded-For", clientIP)
			request.Header.Set("X-Forwarded-Host", originalHost)
			request.Header.Set("X-Forwarded-Proto", proto)
			request.Header.Set("X-Real-IP", clientIP)
			if requestID != "" {
				request.Header.Set("X-Request-ID", requestID)
			}
		},
		ModifyResponse: func(response *http.Response) error {
			info, _ := response.Request.Context().Value(requestInfoKey{}).(*requestInfo)
			if info == nil || info.tx == nil || item.waf == nil {
				return nil
			}
			responseLimit := item.config.ResponseBodyLimit
			if responseLimit < 1024 {
				responseLimit = 1 << 20
			}
			interruption, err := item.waf.processResponse(info.tx, response, item.config.ResponseCheck, responseLimit)
			if err != nil {
				return err
			}
			if interruption != nil && item.config.Mode == "block" {
				info.wafBlocked = true
				replaceWithBlockedResponse(response, info.requestID)
			}
			return nil
		},
		ErrorHandler: p.handleProxyError,
	}
}

func (p *Proxy) handleProxyError(w http.ResponseWriter, r *http.Request, err error) {
	info, _ := r.Context().Value(requestInfoKey{}).(*requestInfo)
	requestID := ""
	if info != nil {
		info.failed.Store(true)
		requestID = info.requestID
	}
	status := http.StatusBadGateway
	action := "error"
	detail := map[string]interface{}{"reason": err.Error()}
	if errors.Is(err, errRequestBodyTooLarge) {
		status = http.StatusRequestEntityTooLarge
		action = "blocked"
		detail["reason"] = "request_too_large"
	} else if errors.Is(err, context.DeadlineExceeded) {
		status = http.StatusGatewayTimeout
		detail["reason"] = "upstream_timeout"
	}
	item := (*p.routes.Load())[requestHostname(r.Host)]
	started := p.now()
	if info != nil && !info.started.IsZero() {
		started = info.started
	}
	if item != nil {
		p.record(item, r, info, started, status, 0, action, detail)
	} else {
		p.log.Warn("上游请求失败", zap.String("host", r.Host), zap.Error(err))
	}
	writeProxyError(w, status, proxyErrorCode(status), proxyErrorMessage(status), requestID)
}

func (p *Proxy) record(item *route, r *http.Request, info *requestInfo, started time.Time, status int, bytes int64, action string, detail map[string]interface{}) {
	p.recordOutcome(item, r, info, started, status, bytes, action, wafOutcome{}, detail)
}

func (p *Proxy) recordOutcome(item *route, r *http.Request, info *requestInfo, started time.Time, status int, bytes int64, action string, outcome wafOutcome, detail map[string]interface{}) {
	if info == nil {
		info = &requestInfo{}
	}
	duration := p.now().Sub(started)
	if p.metrics != nil {
		p.metrics.ObserveRequest(item.config.SiteName, item.config.Mode, action, status, duration)
		p.metrics.ObserveRules(outcome.Rules)
	}
	if p.events == nil {
		return
	}
	path := r.URL.Path
	if len(path) > 2048 {
		path = path[:2048]
	}
	requestBytes := r.ContentLength
	if requestBytes < 0 {
		requestBytes = 0
	}
	if detail == nil {
		detail = map[string]interface{}{}
	}
	detail["host"] = info.originalHost
	detail["status"] = status
	detail["upstream"] = item.config.UpstreamURL
	if item.waf != nil {
		detail["waf_mode"] = item.waf.mode
		detail["rule_count"] = item.waf.ruleCount
	}
	if outcome.WouldBlock {
		detail["would_block"] = true
	}
	fingerprint := sha256.Sum256([]byte(info.clientIP + "|" + r.Method + "|" + path))
	p.events.Record(&models.ShieldEvent{
		SiteID:        item.config.SiteID,
		RequestID:     info.requestID,
		ClientIP:      info.clientIP,
		Method:        r.Method,
		Path:          path,
		Action:        action,
		InboundScore:  outcome.InboundScore,
		OutboundScore: outcome.OutboundScore,
		Rules:         outcome.Rules,
		CWE:           outcome.CWE,
		DurationMs:    int(duration.Milliseconds()),
		RequestBytes:  requestBytes,
		ResponseBytes: bytes,
		Fingerprint:   fingerprint[:],
		Detail:        detail,
	})
}

type responseRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *responseRecorder) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *responseRecorder) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	written, err := w.ResponseWriter.Write(data)
	w.bytes += int64(written)
	return written, err
}

func (w *responseRecorder) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *responseRecorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func readRequestBody(body io.ReadCloser, limit int64) ([]byte, error) {
	if body == nil {
		return nil, nil
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errRequestBodyTooLarge
	}
	return data, nil
}

func replaceWithBlockedResponse(response *http.Response, requestID string) {
	body := []byte(`{"error":{"code":"blocked_by_waf","message":"响应被防护策略阻断","request_id":"` + requestID + `"}}`)
	response.StatusCode = http.StatusForbidden
	response.Status = "403 Forbidden"
	response.Body = io.NopCloser(bytes.NewReader(body))
	response.ContentLength = int64(len(body))
	response.Header.Del("Content-Encoding")
	response.Header.Del("Transfer-Encoding")
	response.Header.Set("Content-Type", "application/json; charset=utf-8")
	response.Header.Set("Content-Length", fmt.Sprintf("%d", len(body)))
	response.Header.Set("X-Content-Type-Options", "nosniff")
}

func requestHostname(raw string) string {
	host := strings.TrimSpace(raw)
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	host = strings.Trim(host, "[]")
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func requestScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func clientIPFromRemoteAddr(remote string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remote))
	if err != nil {
		return strings.TrimSpace(remote)
	}
	return host
}

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

func joinURLPath(a, b *url.URL) (path, rawpath string) {
	if a.RawPath == "" && b.RawPath == "" {
		return singleJoiningSlash(a.Path, b.Path), ""
	}
	apath := a.EscapedPath()
	bpath := b.EscapedPath()
	aslash := strings.HasSuffix(apath, "/")
	bslash := strings.HasPrefix(bpath, "/")
	switch {
	case aslash && bslash:
		return a.Path + b.Path[1:], apath + bpath[1:]
	case !aslash && !bslash:
		return a.Path + "/" + b.Path, apath + "/" + bpath
	}
	return a.Path + b.Path, apath + bpath
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash && a != "" && b != "":
		return a + "/" + b
	}
	return a + b
}

func writeProxyError(w http.ResponseWriter, status int, code, message, requestID string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if requestID != "" {
		w.Header().Set("X-Request-ID", requestID)
	}
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"error":{"code":%q,"message":%q,"request_id":%q}}`, code, message, requestID)
}

func proxyErrorCode(status int) string {
	switch status {
	case http.StatusRequestEntityTooLarge:
		return "request_too_large"
	case http.StatusGatewayTimeout:
		return "upstream_timeout"
	default:
		return "upstream_error"
	}
}

func proxyErrorMessage(status int) string {
	switch status {
	case http.StatusRequestEntityTooLarge:
		return "请求正文超过站点上限"
	case http.StatusGatewayTimeout:
		return "上游响应超时"
	default:
		return "上游服务不可达"
	}
}
