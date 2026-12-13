package sqlmap

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net/http"
	"time"
)

/**
 * client.go - sqlmapapi REST 客户端
 *
 * 封装对 sqlmapapi 的常用调用，供 QuickStartHandler 等高级封装使用。
 * 走同进程反向代理（直接 HTTP 调用 127.0.0.1:8775）。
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
func (c *Client) TaskNew() (string, error) {
	var resp struct {
		Success bool   `json:"success"`
		TaskID  string `json:"taskid"`
	}
	if err := c.get("/task/new", &resp); err != nil {
		return "", err
	}
	if !resp.Success {
		return "", fmt.Errorf("task/new returned success=false")
	}
	return resp.TaskID, nil
}

// OptionSet 设置任务选项（覆盖式）
func (c *Client) OptionSet(taskID string, options map[string]interface{}) error {
	body, _ := json.Marshal(options)
	var resp struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	if err := c.post("/option/"+taskID+"/set", body, &resp); err != nil {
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
func (c *Client) ScanStart(taskID string, options map[string]interface{}) (int, error) {
	body, _ := json.Marshal(options)
	var resp struct {
		Success  bool   `json:"success"`
		EngineID int    `json:"engineid"`
		Message  string `json:"message"`
	}
	if err := c.post("/scan/"+taskID+"/start", body, &resp); err != nil {
		return 0, err
	}
	if !resp.Success {
		return 0, fmt.Errorf("scan/start failed: %s", resp.Message)
	}
	return resp.EngineID, nil
}

// ScanStop 停止扫描
func (c *Client) ScanStop(taskID string) error {
	var resp struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	if err := c.get("/scan/"+taskID+"/stop", &resp); err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("scan/stop failed: %s", resp.Message)
	}
	return nil
}

// ScanKill 强制结束
func (c *Client) ScanKill(taskID string) error {
	var resp struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	if err := c.get("/scan/"+taskID+"/kill", &resp); err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("scan/kill failed: %s", resp.Message)
	}
	return nil
}

// TaskDelete 删除任务
func (c *Client) TaskDelete(taskID string) error {
	var resp struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	if err := c.get("/task/"+taskID+"/delete", &resp); err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("task/delete failed: %s", resp.Message)
	}
	return nil
}

// ScanStatus 查询状态，返回 status: "not running" | "running" | "terminated"
func (c *Client) ScanStatus(taskID string) (status string, returncode int, err error) {
	var resp struct {
		Success    bool   `json:"success"`
		Status     string `json:"status"`
		ReturnCode int    `json:"returncode"`
		Message    string `json:"message"`
	}
	if err := c.get("/scan/"+taskID+"/status", &resp); err != nil {
		return "", 0, err
	}
	if !resp.Success {
		return "", 0, fmt.Errorf("scan/status failed: %s", resp.Message)
	}
	return resp.Status, resp.ReturnCode, nil
}

// ScanData 获取扫描数据
func (c *Client) ScanData(taskID string) (map[string]interface{}, error) {
	var resp map[string]interface{}
	if err := c.get("/scan/"+taskID+"/data", &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// ScanLog 获取日志
func (c *Client) ScanLog(taskID string) ([]map[string]interface{}, error) {
	var resp struct {
		Success bool                     `json:"success"`
		Log     []map[string]interface{} `json:"log"`
		Message string                   `json:"message"`
	}
	if err := c.get("/scan/"+taskID+"/log", &resp); err != nil {
		return nil, err
	}
	return resp.Log, nil
}

// TaskList 列出所有任务（不带 admin token，仅本机）
func (c *Client) TaskList() (map[string]interface{}, error) {
	var resp map[string]interface{}
	if err := c.get("/admin/list", &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// QuickStart 一站式：创建任务 → 设置选项 → 启动扫描
// 返回 taskid 与 engineid（数字型）
//
// sqlmapapi 正确调用顺序：
//  1. POST /task/new                  → 获取 taskid
//  2. POST /option/<taskid>/set        → 用 options 配置任务（关键步骤，不能跳过）
//  3. POST /scan/<taskid>/start        → 启动扫描（body 为空对象 {}，不传 options）
//
// 之前 QuickStart 跳过了 option/set，把 options 直接传给 scan/start，
// 导致 sqlmapapi 把 options 当作未知字段忽略，扫描以默认配置启动（无目标 URL），
// 随后立即 returncode=1 退出，前端表现为"任务创建后立即删除"。
func (c *Client) QuickStart(options map[string]interface{}) (taskID string, engineID int, err error) {
	// 1. 创建任务
	taskID, err = c.TaskNew()
	if err != nil {
		return "", 0, fmt.Errorf("task/new: %w", err)
	}

	// 2. 设置选项（关键步骤：将 options 应用到任务）
	if err = c.OptionSet(taskID, options); err != nil {
		_ = c.TaskDelete(taskID)
		return "", 0, fmt.Errorf("option/set: %w", err)
	}

	// 3. 启动扫描（body 必须为空对象 {}，options 已通过上一步应用）
	engineID, err = c.ScanStart(taskID, map[string]interface{}{})
	if err != nil {
		_ = c.TaskDelete(taskID)
		return "", 0, fmt.Errorf("scan/start: %w", err)
	}
	return taskID, engineID, nil
}

// ============================================================
// HTTP 工具
// ============================================================

func (c *Client) get(path string, out interface{}) error {
	if !c.manager.IsRunning() {
		return fmt.Errorf("sqlmapapi not running")
	}
	u := c.manager.BaseURL() + path
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	c.manager.attachAuth(req)
	resp, err := c.httpc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := ioutil.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	return jsonDecode(bytes.NewReader(body), out)
}

func (c *Client) post(path string, body []byte, out interface{}) error {
	if !c.manager.IsRunning() {
		return fmt.Errorf("sqlmapapi not running")
	}
	u := c.manager.BaseURL() + path
	req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c.manager.attachAuth(req)
	resp, err := c.httpc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := ioutil.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(respBody))
	}
	return jsonDecode(bytes.NewReader(respBody), out)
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
	body, err := ioutil.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"success": false,
			"message": "invalid request body",
		})
		return
	}
	if err := jsonDecode(bytes.NewReader(body), &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"success": false,
			"message": "invalid JSON: " + err.Error(),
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

	taskID, engineID, err := c.QuickStart(req.Options)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{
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
