package proxy

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"skryx/scanner/models"
)

const (
	responsePreviewLimit = 64 * 1024
	requestPreviewLimit  = 16 * 1024

	// pendingTTL 限制未完成草稿的存活时间，避免上游错误或客户端断连造成内存泄漏。
	pendingTTL       = 5 * time.Minute
	pendingSweepGap  = time.Minute
	pendingHardLimit = 2048
)

// FlowSink 接收已完成的代理流量，由调用方决定持久化方式。
type FlowSink func(*models.ProxyFlow)

// flowTracker 同时实现请求与响应修饰器，通过 res.Request 指针关联同一次往返。
type flowTracker struct {
	sink          FlowSink
	log           *zap.Logger
	recordConnect bool

	mu        sync.Mutex
	pending   map[*http.Request]*flowDraft
	lastSweep time.Time
}

type flowDraft struct {
	id         string
	method     string
	url        string
	host       string
	path       string
	headers    map[string]string
	body       string
	requestLen int64
	started    time.Time
}

func newFlowTracker(sink FlowSink, log *zap.Logger, recordConnect bool) *flowTracker {
	return &flowTracker{
		sink:          sink,
		log:           log,
		recordConnect: recordConnect,
		pending:       make(map[*http.Request]*flowDraft),
	}
}

func (t *flowTracker) ModifyRequest(req *http.Request) error {
	if t.sink == nil {
		return nil
	}
	if req.Method == http.MethodConnect {
		if !t.recordConnect {
			return nil
		}
		host := req.Host
		if host == "" {
			host = req.URL.Host
		}
		draft := &flowDraft{
			id:      uuid.NewString(),
			method:  http.MethodConnect,
			url:     "https://" + host + "/",
			host:    host,
			path:    "/",
			headers: flattenHeaders(req.Header),
			started: time.Now(),
		}
		t.track(req, draft)
		return nil
	}

	body, bodyLen := captureRequestBody(req)
	host := req.URL.Host
	if host == "" {
		host = req.Host
	}
	draft := &flowDraft{
		id:         uuid.NewString(),
		method:     req.Method,
		url:        req.URL.String(),
		host:       host,
		path:       req.URL.RequestURI(),
		headers:    flattenHeaders(req.Header),
		body:       body,
		requestLen: bodyLen,
		started:    time.Now(),
	}
	t.track(req, draft)
	t.log.Debug("被动代理请求", zap.String("method", req.Method), zap.String("url", draft.url))
	return nil
}

func (t *flowTracker) track(req *http.Request, draft *flowDraft) {
	now := time.Now()
	t.mu.Lock()
	// 上游错误、超时或客户端断连时 ModifyResponse 不会执行，这里按 TTL 回收残留草稿。
	if now.Sub(t.lastSweep) > pendingSweepGap || len(t.pending) > pendingHardLimit {
		for key, item := range t.pending {
			if now.Sub(item.started) > pendingTTL {
				delete(t.pending, key)
			}
		}
		t.lastSweep = now
	}
	t.pending[req] = draft
	t.mu.Unlock()
}

func (t *flowTracker) ModifyResponse(res *http.Response) error {
	if t.sink == nil || res.Request == nil {
		return nil
	}
	req := res.Request
	t.mu.Lock()
	draft, ok := t.pending[req]
	if ok {
		delete(t.pending, req)
	}
	t.mu.Unlock()
	if !ok || draft == nil {
		return nil
	}

	contentType := res.Header.Get("Content-Type")
	flow := &models.ProxyFlow{
		ID:              draft.id,
		Method:          draft.method,
		URL:             draft.url,
		Host:            draft.host,
		Path:            draft.path,
		StatusCode:      res.StatusCode,
		ReqHeaders:      draft.headers,
		ReqBody:         draft.body,
		RespHeaders:     flattenHeaders(res.Header),
		ContentType:     contentType,
		RequestSize:     draft.requestLen,
		ResponseSize:    res.ContentLength,
		DurationMs:      int(time.Since(draft.started).Milliseconds()),
		HasRequestBody:  draft.body != "",
		HasResponseBody: false,
		CreatedAt:       time.Now(),
	}
	if flow.ResponseSize < 0 {
		flow.ResponseSize = 0
	}

	if draft.method == http.MethodConnect || res.Body == nil || !isTextual(contentType) {
		t.sink(flow)
		return nil
	}

	res.Body = &captureBody{
		reader: res.Body,
		limit:  responsePreviewLimit,
		onDone: func(body string, total int64) {
			flow.RespBody = body
			flow.HasResponseBody = body != ""
			if flow.ResponseSize <= 0 {
				flow.ResponseSize = total
			}
			t.sink(flow)
		},
	}
	return nil
}

// captureBody 在流式返回响应给客户端的同时保留有上限的正文预览。
type captureBody struct {
	reader io.ReadCloser
	limit  int
	buf    bytes.Buffer
	total  int64
	once   sync.Once
	onDone func(string, int64)
}

func (c *captureBody) Read(p []byte) (int, error) {
	n, err := c.reader.Read(p)
	if n > 0 {
		c.total += int64(n)
		if remain := c.limit - c.buf.Len(); remain > 0 {
			if n < remain {
				c.buf.Write(p[:n])
			} else {
				c.buf.Write(p[:remain])
			}
		}
	}
	return n, err
}

func (c *captureBody) Close() error {
	err := c.reader.Close()
	c.once.Do(func() { c.onDone(c.buf.String(), c.total) })
	return err
}

// captureRequestBody 读取请求正文前若干字节并原样恢复请求体，保证转发不受影响。
func captureRequestBody(req *http.Request) (string, int64) {
	if req.Body == nil || req.Body == http.NoBody {
		return "", 0
	}
	size := req.ContentLength
	if size < 0 {
		size = 0
	}
	if !isTextual(req.Header.Get("Content-Type")) {
		return "", size
	}

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, io.LimitReader(req.Body, requestPreviewLimit+1))
	original := req.Body
	req.Body = &restoredBody{
		Reader: io.MultiReader(bytes.NewReader(buf.Bytes()), original),
		Closer: original,
	}

	preview := buf.String()
	if len(preview) > requestPreviewLimit {
		preview = preview[:requestPreviewLimit]
	}
	if size <= 0 && buf.Len() <= requestPreviewLimit {
		size = int64(buf.Len())
	}
	return preview, size
}

type restoredBody struct {
	io.Reader
	io.Closer
}

// sensitiveHeaders 在入库前脱敏，避免代理流量表成为凭据仓库。
var sensitiveHeaders = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
	"x-api-key":           {},
	"x-auth-token":        {},
}

func flattenHeaders(headers http.Header) map[string]string {
	if len(headers) == 0 {
		return nil
	}
	flat := make(map[string]string, len(headers))
	for key, values := range headers {
		if _, sensitive := sensitiveHeaders[strings.ToLower(key)]; sensitive {
			flat[key] = "[REDACTED]"
			continue
		}
		flat[key] = strings.Join(values, ", ")
	}
	return flat
}

// isTextual 仅缓存可读文本正文，二进制与上传内容只记录大小。
func isTextual(contentType string) bool {
	if contentType == "" {
		return true
	}
	lower := strings.ToLower(contentType)
	markers := []string{"json", "xml", "text/", "javascript", "x-www-form-urlencoded", "graphql", "html"}
	for _, marker := range markers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
