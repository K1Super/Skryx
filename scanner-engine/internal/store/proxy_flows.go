package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"skryx/scanner/models"
)

// ProxyFlowFilter 被动代理流量查询条件。
type ProxyFlowFilter struct {
	Host   string
	Method string
	Search string
	Limit  int
	Offset int
}

// InsertProxyFlows 批量写入代理流量，调用方负责批量与重试策略。
func (s *Store) InsertProxyFlows(ctx context.Context, flows []*models.ProxyFlow) error {
	if len(flows) == 0 {
		return nil
	}
	batch := &pgx.Batch{}
	for _, flow := range flows {
		reqHeaders, _ := json.Marshal(flow.ReqHeaders)
		respHeaders, _ := json.Marshal(flow.RespHeaders)
		batch.Queue(
			`INSERT INTO scanner.proxy_flows
			 (id, method, url, host, path, status_code, req_headers, req_body, resp_headers, resp_body,
			  content_type, request_size, response_size, duration_ms, created_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
			flow.ID, flow.Method, flow.URL, flow.Host, flow.Path, flow.StatusCode,
			reqHeaders, flow.ReqBody, respHeaders, flow.RespBody, flow.ContentType,
			flow.RequestSize, flow.ResponseSize, flow.DurationMs, flow.CreatedAt,
		)
	}
	br := s.pool.SendBatch(ctx, batch)
	defer br.Close()
	for range flows {
		if _, err := br.Exec(); err != nil {
			return err
		}
	}
	return nil
}

// ListProxyFlows 分页查询流量列表，列表不返回请求与响应正文。
func (s *Store) ListProxyFlows(ctx context.Context, filter ProxyFlowFilter) ([]*models.ProxyFlow, int, error) {
	if filter.Limit < 1 {
		filter.Limit = 20
	}
	if filter.Limit > 100 {
		filter.Limit = 100
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}

	where, args := proxyFlowWhere(filter)
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM scanner.proxy_flows`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	query := fmt.Sprintf(`SELECT id, method, url, host, path, status_code, content_type,
		request_size, response_size, duration_ms, created_at,
		(req_body <> ''), (resp_body <> '')
		FROM scanner.proxy_flows%s ORDER BY created_at DESC, id DESC LIMIT $%d OFFSET $%d`,
		where, len(args)+1, len(args)+2)
	listArgs := append(append([]any{}, args...), filter.Limit, filter.Offset)

	rows, err := s.pool.Query(ctx, query, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	flows := make([]*models.ProxyFlow, 0, filter.Limit)
	for rows.Next() {
		flow := &models.ProxyFlow{}
		if err := rows.Scan(
			&flow.ID, &flow.Method, &flow.URL, &flow.Host, &flow.Path, &flow.StatusCode,
			&flow.ContentType, &flow.RequestSize, &flow.ResponseSize, &flow.DurationMs,
			&flow.CreatedAt, &flow.HasRequestBody, &flow.HasResponseBody,
		); err != nil {
			return nil, 0, err
		}
		flows = append(flows, flow)
	}
	return flows, total, rows.Err()
}

func proxyFlowWhere(filter ProxyFlowFilter) (string, []any) {
	clauses := make([]string, 0, 3)
	args := make([]any, 0, 3)
	if host := strings.TrimSpace(filter.Host); host != "" {
		args = append(args, host)
		clauses = append(clauses, fmt.Sprintf("host = $%d", len(args)))
	}
	if method := strings.ToUpper(strings.TrimSpace(filter.Method)); method != "" {
		args = append(args, method)
		clauses = append(clauses, fmt.Sprintf("method = $%d", len(args)))
	}
	if search := strings.TrimSpace(filter.Search); search != "" {
		args = append(args, "%"+search+"%")
		clauses = append(clauses, fmt.Sprintf("url ILIKE $%d", len(args)))
	}
	if len(clauses) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

// GetProxyFlow 查询单条流量完整内容。
func (s *Store) GetProxyFlow(ctx context.Context, id string) (*models.ProxyFlow, error) {
	flow := &models.ProxyFlow{}
	var reqHeaders, respHeaders []byte
	err := s.pool.QueryRow(ctx,
		`SELECT id, method, url, host, path, status_code, req_headers, req_body,
		        resp_headers, resp_body, content_type, request_size, response_size, duration_ms, created_at
		 FROM scanner.proxy_flows WHERE id::text = $1`, id,
	).Scan(
		&flow.ID, &flow.Method, &flow.URL, &flow.Host, &flow.Path, &flow.StatusCode,
		&reqHeaders, &flow.ReqBody, &respHeaders, &flow.RespBody, &flow.ContentType,
		&flow.RequestSize, &flow.ResponseSize, &flow.DurationMs, &flow.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(reqHeaders, &flow.ReqHeaders)
	_ = json.Unmarshal(respHeaders, &flow.RespHeaders)
	flow.HasRequestBody = flow.ReqBody != ""
	flow.HasResponseBody = flow.RespBody != ""
	return flow, nil
}

// ListProxyFlowHosts 返回出现次数最多的主机，用于筛选下拉。
func (s *Store) ListProxyFlowHosts(ctx context.Context, limit int) ([]string, error) {
	if limit < 1 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx,
		`SELECT host FROM scanner.proxy_flows WHERE host <> ''
		 GROUP BY host ORDER BY count(*) DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	hosts := make([]string, 0, limit)
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return nil, err
		}
		hosts = append(hosts, host)
	}
	return hosts, rows.Err()
}

// ClearProxyFlows 清空全部流量记录。
func (s *Store) ClearProxyFlows(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM scanner.proxy_flows`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// PruneProxyFlows 仅保留最新 keep 条记录，避免代理流量无限增长。
func (s *Store) PruneProxyFlows(ctx context.Context, keep int) (int64, error) {
	if keep < 1 {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM scanner.proxy_flows WHERE id IN (
			SELECT id FROM scanner.proxy_flows ORDER BY created_at DESC, id DESC OFFSET $1
		)`, keep)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
