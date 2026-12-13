package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"go.uber.org/zap"

	"skryx/scanner/internal/flows"
	"skryx/scanner/internal/store"
	"skryx/scanner/models"
)

// hopByHopHeaders 回放时剔除的逐跳头，避免把代理链细节带入扫描请求。
var hopByHopHeaders = map[string]struct{}{
	"host":                {},
	"content-length":      {},
	"connection":          {},
	"proxy-connection":    {},
	"proxy-authorization": {},
	"transfer-encoding":   {},
	"upgrade":             {},
	"keep-alive":          {},
	"te":                  {},
	"trailer":             {},
}

// ListProxyFlows 分页查询代理流量，并附带主机筛选项。
func (e *Engine) ListProxyFlows(ctx context.Context, host, method, search string, page, pageSize int) (map[string]interface{}, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}

	items, total, err := e.store.ListProxyFlows(ctx, store.ProxyFlowFilter{
		Host:   host,
		Method: method,
		Search: search,
		Limit:  pageSize,
		Offset: (page - 1) * pageSize,
	})
	if err != nil {
		return nil, err
	}
	if items == nil {
		items = []*models.ProxyFlow{}
	}
	hosts, err := e.store.ListProxyFlowHosts(ctx, 50)
	if err != nil {
		e.log.Warn("读取代理主机列表失败", zap.Error(err))
		hosts = []string{}
	}
	return map[string]interface{}{
		"data":     items,
		"total":    total,
		"page":     page,
		"pageSize": pageSize,
		"hosts":    hosts,
	}, nil
}

// GetProxyFlow 查询单条流量完整内容。
func (e *Engine) GetProxyFlow(ctx context.Context, id string) (*models.ProxyFlow, error) {
	return e.store.GetProxyFlow(ctx, id)
}

// ClearProxyFlows 清空全部流量记录。
func (e *Engine) ClearProxyFlows(ctx context.Context) (int64, error) {
	return e.store.ClearProxyFlows(ctx)
}

// StartScanFromFlow 使用流量记录的 URL 与请求头创建扫描任务。
func (e *Engine) StartScanFromFlow(ctx context.Context, flowID string) (map[string]interface{}, error) {
	flow, err := e.store.GetProxyFlow(ctx, flowID)
	if err != nil {
		return nil, err
	}
	target := strings.TrimSpace(flow.URL)
	parsed, err := url.Parse(target)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, errors.New("流量 URL 不合法，无法投递扫描")
	}

	headers := make(map[string]string, len(flow.ReqHeaders))
	for key, value := range flow.ReqHeaders {
		if _, skip := hopByHopHeaders[strings.ToLower(key)]; skip {
			continue
		}
		if strings.TrimSpace(value) == "" {
			continue
		}
		headers[key] = value
	}
	rawHeaders, err := json.Marshal(headers)
	if err != nil {
		return nil, fmt.Errorf("序列化请求头失败: %w", err)
	}

	return e.StartScan(ctx, map[string]interface{}{
		"target":      target,
		"name":        fmt.Sprintf("代理回放 %s %s", flow.Method, flow.Path),
		"targetType":  "web",
		"templateSet": "official",
		"tags":        []string{"cve", "exposure", "sqli", "xss", "ssrf", "lfi", "rce"},
		"severities":  []string{"critical", "high"},
		"headers":     string(rawHeaders),
	})
}

// ProxyCACertificate 返回 MITM CA 证书内容，供浏览器安装信任。
func (e *Engine) ProxyCACertificate() ([]byte, string, error) {
	data, err := os.ReadFile(e.cfg.ProxyCACert)
	if err != nil {
		return nil, "", err
	}
	return data, "skryx-mitm-ca.crt", nil
}

// ProxyStatus 返回被动代理运行参数与 MITM 可用性。
func (e *Engine) ProxyStatus() map[string]interface{} {
	mitm := false
	if e.cfg.ProxyCACert != "" && e.cfg.ProxyCAKey != "" {
		if _, certErr := os.Stat(e.cfg.ProxyCACert); certErr == nil {
			if _, keyErr := os.Stat(e.cfg.ProxyCAKey); keyErr == nil {
				mitm = true
			}
		}
	}
	return map[string]interface{}{
		"listen_port":  e.cfg.ProxyPort,
		"mitm_enabled": mitm,
		"ca_cert":      e.cfg.ProxyCACert,
		"retention":    flows.Retention,
	}
}
