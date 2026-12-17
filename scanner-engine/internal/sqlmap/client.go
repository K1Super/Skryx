package sqlmap

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

/**
 * client.go - sqlmapapi REST 客户端
 *
 * 封装对 sqlmapapi 的常用调用，供 QuickStartHandler 与破坏性操作接口使用。
 * 所有请求携带上下文并限制响应体大小，避免上游挂起或异常响应拖垮管理台。
 *
 * 端点对照（sqlmapapi REST API）：
 *   GET  /task/new                     创建任务
 *   GET  /task/<id>/delete             删除任务
 *   GET  /admin/list                   任务列表（需 admin token）
 *   GET  /option/<id>/list             列出任务选项
 *   POST /option/<id>/set              设置选项
 *   POST /scan/<id>/start              启动扫描
 *   GET  /scan/<id>/stop               停止扫描
 *   GET  /scan/<id>/kill               强制结束
 *   GET  /scan/<id>/status             查询状态
 *   GET  /scan/<id>/data               获取扫描数据
 *   GET  /scan/<id>/log                获取日志
 *   GET  /download/<id>/<target>/<f>   下载文件
 */

const (
	maxClientResponseBytes = 8 << 20
	maxQuickStartBodyBytes = 1 << 20
	maxErrorSnippetBytes   = 200
)

// Client 是 sqlmapapi 的 REST 客户端
type Client struct {
	manager *Manager
	httpc   *http.Client
}

// NewClient 创建客户端实例
func NewClient(m *Manager) *Client {
	return &Client{
		manager: m,
		httpc:   &http.Client{Timeout: 30 * time.Second},
	}
}

// TaskNew 创建新任务，返回 sqlmapapi 的 taskid
func (c *Client) TaskNew(ctx context.Context) (string, error) {
	var resp struct {
		Success bool   `json:"success"`
		TaskID  string `json:"taskid"`
	}
	if err := c.get(ctx, "/task/new", &resp); err != nil {
		return "", err
	}
	if !resp.Success {
		return "", fmt.Errorf("task/new returned success=false")
	}
	return resp.TaskID, nil
}

// OptionSet 设置任务选项（覆盖式）
func (c *Client) OptionSet(ctx context.Context, taskID string, options map[string]interface{}) error {
	if err := ValidateOptions(options); err != nil {
		return err
	}
	body, _ := json.Marshal(options)
	var resp struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	if err := c.post(ctx, "/option/"+taskID+"/set", body, &resp); err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("option/set failed: %s", resp.Message)
	}
	return nil
}

// ScanStart 启动扫描（可同时设置额外选项）
// 返回 engineID（sqlmapapi 返回的数字型引擎 ID）
//
// 注：sqlmapapi 的 /scan/<id>/start 响应中 engineid 是 number 类型（如 21868），
// 不是 string。此处用 int 接收，避免 JSON 反序列化失败。
// 调用方应通过 fmt.Sprintf 转换为字符串再回传给前端。
func (c *Client) ScanStart(ctx context.Context, taskID string, options map[string]interface{}) (int, error) {
	body, _ := json.Marshal(options)
	var resp struct {
		Success  bool   `json:"success"`
		EngineID int    `json:"engineid"`
		Message  string `json:"message"`
	}
	if err := c.post(ctx, "/scan/"+taskID+"/start", body, &resp); err != nil {
		return 0, err
	}
	if !resp.Success {
		return 0, fmt.Errorf("scan/start failed: %s", resp.Message)
	}
	return resp.EngineID, nil
}

// ScanStop 停止扫描
func (c *Client) ScanStop(ctx context.Context, taskID string) error {
	var resp struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	if err := c.get(ctx, "/scan/"+taskID+"/stop", &resp); err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("scan/stop failed: %s", resp.Message)
	}
	return nil
}

// ScanKill 强制结束
func (c *Client) ScanKill(ctx context.Context, taskID string) error {
	var resp struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	if err := c.get(ctx, "/scan/"+taskID+"/kill", &resp); err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("scan/kill failed: %s", resp.Message)
	}
	return nil
}

// TaskDelete 删除任务
func (c *Client) TaskDelete(ctx context.Context, taskID string) error {
	var resp struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	if err := c.get(ctx, "/task/"+taskID+"/delete", &resp); err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("task/delete failed: %s", resp.Message)
	}
	return nil
}

// ScanStatus 查询状态，返回 status: "not running" | "running" | "terminated"
func (c *Client) ScanStatus(ctx context.Context, taskID string) (status string, returncode int, err error) {
	var resp struct {
		Success    bool   `json:"success"`
		Status     string `json:"status"`
		ReturnCode int    `json:"returncode"`
		Message    string `json:"message"`
	}
	if err := c.get(ctx, "/scan/"+taskID+"/status", &resp); err != nil {
		return "", 0, err
	}
	if !resp.Success {
		return "", 0, fmt.Errorf("scan/status failed: %s", resp.Message)
	}
	return resp.Status, resp.ReturnCode, nil
}

// ScanData 获取扫描数据
func (c *Client) ScanData(ctx context.Context, taskID string) (map[string]interface{}, error) {
	var resp map[string]interface{}
	if err := c.get(ctx, "/scan/"+taskID+"/data", &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// ScanLog 获取日志
func (c *Client) ScanLog(ctx context.Context, taskID string) ([]map[string]interface{}, error) {
	var resp struct {
		Success bool                     `json:"success"`
		Log     []map[string]interface{} `json:"log"`
		Message string                   `json:"message"`
	}
	if err := c.get(ctx, "/scan/"+taskID+"/log", &resp); err != nil {
		return nil, err
	}
	return resp.Log, nil
}

// TaskList 列出所有任务（不带 admin token，仅本机）
func (c *Client) TaskList(ctx context.Context) (map[string]interface{}, error) {
	var resp map[string]interface{}
	if err := c.get(ctx, "/admin/list", &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// QuickStart 一站式：创建任务 → 设置选项 → 启动扫描
// 返回 taskid 与 engineid（数字型）
//
// 调用顺序不能变更：
//  1. POST /task/new                  → 获取 taskid
//  2. POST /option/<taskid>/set        → 用 options 配置任务
//  3. POST /scan/<taskid>/start        → 启动扫描（body 为空对象 {}）
func (c *Client) QuickStart(ctx context.Context, options map[string]interface{}) (taskID string, engineID int, err error) {
	// 1. 创建任务
	taskID, err = c.TaskNew(ctx)
	if err != nil {
		return "", 0, fmt.Errorf("task/new: %w", err)
	}

	// 2. 设置选项（关键步骤：将 options 应用到任务）
	if err = c.OptionSet(ctx, taskID, options); err != nil {
		_ = c.TaskDelete(context.WithoutCancel(ctx), taskID)
		return "", 0, fmt.Errorf("option/set: %w", err)
	}

	// 3. 启动扫描（body 必须为空对象 {}，options 已通过上一步应用）
	engineID, err = c.ScanStart(ctx, taskID, map[string]interface{}{})
	if err != nil {
		_ = c.TaskDelete(context.WithoutCancel(ctx), taskID)
		return "", 0, fmt.Errorf("scan/start: %w", err)
	}
	return taskID, engineID, nil
}

// ============================================================
// HTTP 工具
// ============================================================

func (c *Client) get(ctx context.Context, path string, out interface{}) error {
	return c.do(ctx, http.MethodGet, path, nil, out)
}

func (c *Client) post(ctx context.Context, path string, body []byte, out interface{}) error {
	return c.do(ctx, http.MethodPost, path, body, out)
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, out interface{}) error {
	if !c.manager.IsRunning() {
		return fmt.Errorf("sqlmapapi not running")
	}
	u := c.manager.BaseURL() + path
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c.manager.attachAuth(req)

	resp, err := c.httpc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxClientResponseBytes))
	if err != nil {
		return fmt.Errorf("读取 sqlmapapi 响应失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, errorSnippet(respBody))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(respBody, out)
}

// errorSnippet 截断上游错误正文，避免超长内容进入错误链。
func errorSnippet(body []byte) string {
	if len(body) > maxErrorSnippetBytes {
		return string(body[:maxErrorSnippetBytes]) + "..."
	}
	return string(body)
}

// ============================================================
// QuickStart HTTP Handler
// ============================================================

// QuickStartHandler 一站式创建并启动扫描任务
// POST /api/sqlmap/quick-start
// Body: { "options": { "url": "...", "getBanner": true, ... } }
// 返回: { "success": true, "taskid": "...", "engineid": "..." }
func (c *Client) QuickStartHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{
			"success": false,
			"message": "method not allowed",
		})
		return
	}

	var req struct {
		Options map[string]interface{} `json:"options"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxQuickStartBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"success": false,
			"message": "invalid request body",
		})
		return
	}
	if len(req.Options) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"success": false,
			"message": "options required",
		})
		return
	}
	if err := ValidateOptions(req.Options); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]interface{}{
			"success": false,
			"message": err.Error(),
		})
		return
	}

	// 验证至少有 URL 或 direct
	hasTarget := false
	for _, k := range []string{"url", "direct", "logFile", "bulkFile", "requestFile", "googleDork", "configFile", "openApiFile"} {
		if v, ok := req.Options[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				hasTarget = true
				break
			}
		}
	}
	if !hasTarget {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"success": false,
			"message": "at least one of [url, direct, logFile, bulkFile, requestFile, googleDork, configFile, openApiFile] is required",
		})
		return
	}

	taskID, engineID, err := c.QuickStart(r.Context(), req.Options)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success":  true,
		"taskid":   taskID,
		"engineid": fmt.Sprintf("%d", engineID),
	})
}
