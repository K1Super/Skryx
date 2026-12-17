// Package flow 是代理流量领域的应用服务：查询、清空与流量回放扫描。
package flow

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

// Store 是代理流量领域所需的持久化能力。
type Store interface {
	ListProxyFlows(ctx context.Context, filter store.ProxyFlowFilter) ([]*models.ProxyFlow, int, error)
	ListProxyFlowHosts(ctx context.Context, limit int) ([]string, error)
	GetProxyFlow(ctx context.Context, id string) (*models.ProxyFlow, error)
	ClearProxyFlows(ctx context.Context) (int64, error)
}

// Scanner 从流量记录发起扫描任务，由扫描服务实现。
type Scanner interface {
	StartScan(ctx context.Context, req map[string]interface{}) (map[string]interface{}, error)
}

// Config 是代理流量服务需要的运行参数快照。
type Config struct {
	ProxyPort   int
	ProxyCACert string
	ProxyCAKey  string
}

// Service 负责被动代理流量的查询与回放。
type Service struct {
	store   Store
	scanner Scanner
	cfg     Config
	log     *zap.Logger
}

func New(st Store, scanner Scanner, cfg Config, log *zap.Logger) *Service {
	return &Service{store: st, scanner: scanner, cfg: cfg, log: log}
}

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

// List 分页查询代理流量，并附带主机筛选项。
func (s *Service) List(ctx context.Context, host, method, search string, page, pageSize int) (map[string]interface{}, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}

	items, total, err := s.store.ListProxyFlows(ctx, store.ProxyFlowFilter{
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
	hosts, err := s.store.ListProxyFlowHosts(ctx, 50)
	if err != nil {
		s.log.Warn("读取代理主机列表失败", zap.Error(err))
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

// Get 查询单条流量完整内容。
func (s *Service) Get(ctx context.Context, id string) (*models.ProxyFlow, error) {
	return s.store.GetProxyFlow(ctx, id)
}

// Clear 清空全部流量记录。
func (s *Service) Clear(ctx context.Context) (int64, error) {
	return s.store.ClearProxyFlows(ctx)
}

// StartScanFromFlow 使用流量记录的 URL 与请求头创建扫描任务。
func (s *Service) StartScanFromFlow(ctx context.Context, flowID, authzID string) (map[string]interface{}, error) {
	flow, err := s.store.GetProxyFlow(ctx, flowID)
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

	return s.scanner.StartScan(ctx, map[string]interface{}{
		"target":      target,
		"name":        fmt.Sprintf("代理回放 %s %s", flow.Method, flow.Path),
		"targetType":  "web",
		"authzId":     authzID,
		"templateSet": "official",
		"tags":        []string{"cve", "exposure", "sqli", "xss", "ssrf", "lfi", "rce"},
		"severities":  []string{"critical", "high"},
		"headers":     string(rawHeaders),
	})
}

// CACertificate 返回 MITM CA 证书内容，供浏览器安装信任。
func (s *Service) CACertificate() ([]byte, string, error) {
	data, err := os.ReadFile(s.cfg.ProxyCACert)
	if err != nil {
		return nil, "", err
	}
	return data, "skryx-mitm-ca.crt", nil
}

// Status 返回被动代理运行参数与 MITM 可用性。
func (s *Service) Status() map[string]interface{} {
	mitm := false
	if s.cfg.ProxyCACert != "" && s.cfg.ProxyCAKey != "" {
		if _, certErr := os.Stat(s.cfg.ProxyCACert); certErr == nil {
			if _, keyErr := os.Stat(s.cfg.ProxyCAKey); keyErr == nil {
				mitm = true
			}
		}
	}
	return map[string]interface{}{
		"listen_port":  s.cfg.ProxyPort,
		"mitm_enabled": mitm,
		"ca_cert":      s.cfg.ProxyCACert,
		"retention":    flows.Retention,
	}
}
