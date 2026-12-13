package crawler

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"go.uber.org/zap"
)

// Crawler 调用官方 katana 二进制进行 URL 发现。
type Crawler struct {
	bin       string
	userAgent string
	timeout   int
	log       *zap.Logger
}

func New(bin, userAgent string, timeout int, log *zap.Logger) *Crawler {
	return &Crawler{bin: bin, userAgent: userAgent, timeout: timeout, log: log}
}

type katanaItem struct {
	Endpoint string `json:"endpoint"`
	Request  struct {
		Endpoint string `json:"endpoint"`
		Method   string `json:"method"`
	} `json:"request"`
}

// Start 运行 katana 并返回去重后的 URL 列表；concurrency 小于 1 时使用内置默认值。
func (c *Crawler) Start(ctx context.Context, target string, maxDepth, maxPages, timeout, concurrency int, headers map[string]string) ([]string, error) {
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
	for k, v := range headers {
		args = append(args, "-H", k+": "+v)
	}

	cmd := exec.CommandContext(ctx, c.bin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("启动 katana 失败: %w", err)
	}

	seen := make(map[string]struct{})
	urls := make([]string, 0, maxPages)
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	for scanner.Scan() {
		if len(urls) >= maxPages {
			break
		}
		var item katanaItem
		if err := json.Unmarshal(scanner.Bytes(), &item); err != nil {
			continue
		}
		endpoint := item.Request.Endpoint
		if endpoint == "" {
			endpoint = item.Endpoint
		}
		endpoint = strings.TrimSpace(endpoint)
		if endpoint == "" {
			continue
		}
		if _, ok := seen[endpoint]; ok {
			continue
		}
		seen[endpoint] = struct{}{}
		urls = append(urls, endpoint)
	}

	waitErr := cmd.Wait()
	if waitErr != nil && ctx.Err() != nil {
		return urls, ctx.Err()
	}
	if waitErr != nil {
		return urls, fmt.Errorf("katana 执行失败: %w", waitErr)
	}
	return urls, nil
}
