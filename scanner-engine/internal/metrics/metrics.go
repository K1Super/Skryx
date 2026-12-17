// Package metrics 维护控制面进程内的 Prometheus 文本指标。
// 只记录 HTTP 请求与延迟；任务、队列、连接池等动态量在抓取时查询数据库。
package metrics

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var durationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type requestKey struct {
	method string
	route  string
	status int
}

// Registry 是并发安全的 HTTP 指标注册表。
type Registry struct {
	mu sync.Mutex

	requests      map[requestKey]uint64
	durationCount uint64
	durationSum   float64
	buckets       [11]uint64
}

// New 创建空指标注册表。
func New() *Registry {
	return &Registry{requests: map[requestKey]uint64{}}
}

// ObserveHTTP 记录一次控制面请求；route 使用 chi 路由模板，避免路径参数放大基数。
func (r *Registry) ObserveHTTP(method, route string, status int, duration time.Duration) {
	if r == nil {
		return
	}
	seconds := duration.Seconds()
	if seconds < 0 {
		seconds = 0
	}
	r.mu.Lock()
	r.requests[requestKey{method: method, route: route, status: status}]++
	r.durationCount++
	r.durationSum += seconds
	for index, bound := range durationBuckets {
		if seconds <= bound {
			r.buckets[index]++
		}
	}
	r.mu.Unlock()
}

// Write 输出 HTTP 指标文本。
func (r *Registry) Write(w io.Writer) {
	if r == nil {
		return
	}
	r.mu.Lock()
	requests := make(map[requestKey]uint64, len(r.requests))
	for key, value := range r.requests {
		requests[key] = value
	}
	durationCount, durationSum, buckets := r.durationCount, r.durationSum, r.buckets
	r.mu.Unlock()

	fmt.Fprintf(w, "# HELP skryx_http_requests_total 控制面 HTTP 请求数\n")
	fmt.Fprintf(w, "# TYPE skryx_http_requests_total counter\n")
	keys := make([]requestKey, 0, len(requests))
	for key := range requests {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(left, right int) bool {
		if keys[left].route != keys[right].route {
			return keys[left].route < keys[right].route
		}
		if keys[left].method != keys[right].method {
			return keys[left].method < keys[right].method
		}
		return keys[left].status < keys[right].status
	})
	for _, key := range keys {
		fmt.Fprintf(w, "skryx_http_requests_total{route=\"%s\",method=\"%s\",status=\"%d\"} %d\n",
			escapeLabel(key.route), escapeLabel(key.method), key.status, requests[key])
	}

	fmt.Fprintf(w, "# HELP skryx_http_request_duration_seconds 控制面请求耗时\n")
	fmt.Fprintf(w, "# TYPE skryx_http_request_duration_seconds histogram\n")
	for index, bound := range durationBuckets {
		fmt.Fprintf(w, "skryx_http_request_duration_seconds_bucket{le=\"%s\"} %d\n",
			strconv.FormatFloat(bound, 'g', -1, 64), buckets[index])
	}
	fmt.Fprintf(w, "skryx_http_request_duration_seconds_bucket{le=\"+Inf\"} %d\n", durationCount)
	fmt.Fprintf(w, "skryx_http_request_duration_seconds_sum %s\n",
		strconv.FormatFloat(durationSum, 'g', -1, 64))
	fmt.Fprintf(w, "skryx_http_request_duration_seconds_count %d\n", durationCount)
}

func escapeLabel(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return replacer.Replace(value)
}
