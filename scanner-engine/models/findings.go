package models

// FindingCount 是发现聚合中的一个分组计数。
type FindingCount struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// FindingsStats 是发现列表的聚合结果，供工作台概览与筛选统计使用。
// 所有分组计数都覆盖全部发现；Open 只排除误报与已修复。
type FindingsStats struct {
	TaskID     string         `json:"task_id,omitempty"`
	Total      int            `json:"total"`
	Open       int            `json:"open"`
	TypeCount  int            `json:"type_count"`
	BySeverity map[string]int `json:"by_severity"`
	ByStatus   map[string]int `json:"by_status"`
	BySource   map[string]int `json:"by_source"`
	TopTypes   []FindingCount `json:"top_types"`
	TopURLs    []FindingCount `json:"top_urls"`
}
