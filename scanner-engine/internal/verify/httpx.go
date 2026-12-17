package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	userAgent    = "Skryx-Verifier/1.0"
	maxBodySize  = 512 << 10
	excerptSize  = 2048
	probeTimeout = 15 * time.Second
)

// Probe 是一次请求与响应的可复核快照，正文只保留片段与哈希。
type Probe struct {
	URL        string `json:"url"`
	Method     string `json:"method"`
	StatusCode int    `json:"status_code"`
	Length     int    `json:"length"`
	SHA256     string `json:"sha256"`
	Truncated  bool   `json:"truncated"`
	DurationMS int64  `json:"duration_ms"`
	Excerpt    string `json:"excerpt,omitempty"`
	Error      string `json:"error,omitempty"`

	body []byte
}

func probe(ctx context.Context, client *http.Client, method, rawURL string) *Probe {
	started := time.Now()
	result := &Probe{URL: rawURL, Method: method}
	requestCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, method, rawURL, nil)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	request.Header.Set("User-Agent", userAgent)
	request.Header.Set("Accept", "*/*")
	result.DurationMS = time.Since(started).Milliseconds()

	response, err := client.Do(request)
	if err != nil {
		result.Error = err.Error()
		result.DurationMS = time.Since(started).Milliseconds()
		return result
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, maxBodySize+1))
	if err != nil {
		result.Error = err.Error()
	}
	if len(body) > maxBodySize {
		body = body[:maxBodySize]
		result.Truncated = true
	}
	result.body = body
	result.StatusCode = response.StatusCode
	result.Length = len(body)
	sum := sha256.Sum256(body)
	result.SHA256 = hex.EncodeToString(sum[:])
	result.Excerpt = excerpt(body, 0, excerptSize)
	result.DurationMS = time.Since(started).Milliseconds()
	return result
}

func excerpt(body []byte, center, size int) string {
	if len(body) <= size {
		return strings.ToValidUTF8(string(body), "?")
	}
	start := center - size/2
	if start < 0 {
		start = 0
	}
	end := start + size
	if end > len(body) {
		end = len(body)
		start = end - size
	}
	return strings.ToValidUTF8(string(body[start:end]), "?")
}

// evidenceJSON 把验证过程序列化为证据正文，包含每个请求的 URL 与响应摘要。
func evidenceJSON(payload map[string]interface{}) []byte {
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return []byte(fmt.Sprintf(`{"error":%q}`, err.Error()))
	}
	return data
}

func statusEqual(left, right *Probe) bool {
	return left.StatusCode == right.StatusCode && left.Error == "" && right.Error == ""
}

// lengthTolerance 允许页面存在少量动态内容（随机 token、时间戳），超过阈值才算“行为变化”。
func lengthTolerance(base int) int {
	tolerance := base / 50
	if tolerance < 16 {
		return 16
	}
	return tolerance
}

func withinTolerance(left, right, tolerance int) bool {
	diff := left - right
	if diff < 0 {
		diff = -diff
	}
	return diff <= tolerance
}
