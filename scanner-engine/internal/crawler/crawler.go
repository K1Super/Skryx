package crawler

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"skryx/scanner/internal/execproc"
)

// maxOutputLineBytes katana JSONL 单行上限。
const maxOutputLineBytes = 4 << 20

// Crawler 调用官方 katana 二进制进行 URL 发现。
type Crawler struct {
	bin       string
	userAgent string
	timeout   int
}

func New(bin, userAgent string, timeout int) *Crawler {
	return &Crawler{bin: bin, userAgent: userAgent, timeout: timeout}
}

type katanaItem struct {
	Endpoint string `json:"endpoint"`
	Request  struct {
		Endpoint string `json:"endpoint"`
		Method   string `json:"method"`
	} `json:"request"`
}

// Start 运行 katana 并返回去重后的 URL 列表；concurrency 小于 1 时使用内置默认值。
// 达到 maxPages 后由 execproc 终止子进程并回收管道，避免阻塞后续任务。
func (c *Crawler) Start(ctx context.Context, target string, maxDepth, maxPages, timeout, concurrency int, headers map[string]string, proxy string) ([]string, error) {
	if timeout <= 0 {
		timeout = c.timeout
	}
	if concurrency < 1 {
		concurrency = 10
	}
	args := []string{
		"-u", target,
		"-jsonl",
		"-silent",
		"-no-color",
		"-d", strconv.Itoa(maxDepth),
		"-timeout", strconv.Itoa(timeout),
		"-c", strconv.Itoa(concurrency),
	}
	if c.userAgent != "" {
		args = append(args, "-H", "User-Agent: "+c.userAgent)
	}
	if strings.TrimSpace(proxy) != "" {
		args = append(args, "-proxy", proxy)
	}
	for k, v := range headers {
		args = append(args, "-H", k+": "+v)
	}

	seen := make(map[string]struct{})
	urls := make([]string, 0, maxPages)

	_, err := execproc.Run(ctx,
		execproc.Spec{Name: "katana", Path: c.bin, Args: args},
		execproc.Options{MaxLineBytes: maxOutputLineBytes},
		func(line []byte) (bool, error) {
			var item katanaItem
			if err := json.Unmarshal(line, &item); err != nil {
				return false, nil
			}
			endpoint := item.Request.Endpoint
			if endpoint == "" {
				endpoint = item.Endpoint
			}
			endpoint = strings.TrimSpace(endpoint)
			if endpoint == "" {
				return false, nil
			}
			if _, ok := seen[endpoint]; ok {
				return false, nil
			}
			seen[endpoint] = struct{}{}
			urls = append(urls, endpoint)
			return len(urls) >= maxPages, nil
		})
	if err != nil {
		return urls, err
	}
	return urls, nil
}
