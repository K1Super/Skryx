package models

// ScanLogin 描述扫描前的登录流程；所有步骤共享同一个 Cookie 会话。
// 变量通过 {{name}} 在后续步骤的 URL、请求头与正文中引用。
type ScanLogin struct {
	Steps           []ScanLoginStep `json:"steps"`
	SuccessStatus   int             `json:"success_status,omitempty"`
	SuccessContains string          `json:"success_contains,omitempty"`
}

// ScanLoginStep 是登录流程中的一次请求，可附带正则提取。
type ScanLoginStep struct {
	URL     string             `json:"url"`
	Method  string             `json:"method,omitempty"`
	Headers map[string]string  `json:"headers,omitempty"`
	Body    string             `json:"body,omitempty"`
	Extract []ScanLoginExtract `json:"extract,omitempty"`
}

// ScanLoginExtract 从响应正文提取变量，供后续步骤引用。
type ScanLoginExtract struct {
	Name  string `json:"name"`
	Regex string `json:"regex"`
}
