package templates

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"go.uber.org/zap"
	"gopkg.in/yaml.v3"
)

// cacheVersion 索引缓存结构版本，解析逻辑变化时必须递增以强制重建。
const cacheVersion = 2

// Template 模板索引条目，同时服务于模板中心展示与扫描任务解析。
type Template struct {
	Key         string   `json:"key"`
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Source      string   `json:"source"`
	Type        string   `json:"type"`
	Category    string   `json:"category"`
	Severity    string   `json:"severity"`
	Author      string   `json:"author"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
	CWE         string   `json:"cwe"`
	CVSS        float64  `json:"cvss"`
	Path        string   `json:"path"`
	// File 仅用于执行与缓存，不对外返回，避免暴露服务器内部路径。
	File string `json:"-"`
}

// TagCount 标签聚合项。
type TagCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Facets 模板库聚合统计，供前端筛选器直接使用。
type Facets struct {
	Total      int            `json:"total"`
	Sources    map[string]int `json:"sources"`
	Types      map[string]int `json:"types"`
	Severities map[string]int `json:"severities"`
	Tags       []TagCount     `json:"tags"`
}

// Index 只读模板索引，构建完成后无写入，可并发查询。
type Index struct {
	entries []*Template
	byKey   map[string]*Template
	byID    map[string][]*Template
	facets  Facets
}

// Query 模板中心查询条件；Tags 与 Severities 为“任一匹配”语义。
type Query struct {
	Source     string
	Type       string
	Search     string
	Severities []string
	Tags       []string
	Page       int
	PageSize   int
}

// Result 模板分页结果。
type Result struct {
	Data     []*Template `json:"data"`
	Total    int         `json:"total"`
	Page     int         `json:"page"`
	PageSize int         `json:"pageSize"`
	Facets   Facets      `json:"facets"`
}

type rootSpec struct {
	source string
	dir    string
}

type rootFile struct {
	source string
	abs    string
	rel    string
	size   int64
	mod    int64
}

type yamlDoc struct {
	ID   string `yaml:"id"`
	Info struct {
		Name           string `yaml:"name"`
		Author         any    `yaml:"author"`
		Severity       string `yaml:"severity"`
		Description    string `yaml:"description"`
		Tags           any    `yaml:"tags"`
		Classification struct {
			CWEID     any     `yaml:"cwe-id"`
			CVSSScore float64 `yaml:"cvss-score"`
		} `yaml:"classification"`
	} `yaml:"info"`
}

type cacheFile struct {
	Version     int           `json:"version"`
	Fingerprint string        `json:"fingerprint"`
	Entries     []*cacheEntry `json:"entries"`
}

// cacheEntry 在缓存中保留模板文件路径，对外响应由 Template 的 json 标签排除。
type cacheEntry struct {
	Template
	File string `json:"file"`
}

// Build 扫描自定义与官方模板目录并构建索引，命中缓存时直接加载。
func Build(customDir, officialDir, cachePath string, log *zap.Logger) *Index {
	roots := []rootSpec{
		{source: "custom", dir: customDir},
		{source: "official", dir: officialDir},
	}
	files := collectFiles(roots, log)
	fingerprint := fingerprintOf(files)

	if cached, ok := loadCache(cachePath, fingerprint, log); ok {
		log.Info("模板索引已从缓存加载", zap.Int("templates", len(cached)))
		return newIndex(cached)
	}

	started := time.Now()
	entries := make([]*Template, 0, len(files))
	for _, file := range files {
		if tpl := parseFile(file); tpl != nil {
			entries = append(entries, tpl)
		}
	}
	idx := newIndex(entries)
	log.Info("模板索引构建完成",
		zap.Int("files", len(files)),
		zap.Int("templates", idx.facets.Total),
		zap.Duration("duration", time.Since(started)),
	)
	saveCache(cachePath, fingerprint, entries, log)
	return idx
}

// collectFiles 收集目录下的模板文件元信息，隐藏目录与辅助目录不参与索引。
func collectFiles(roots []rootSpec, log *zap.Logger) []rootFile {
	files := make([]rootFile, 0, 16000)
	for _, root := range roots {
		info, err := os.Stat(root.dir)
		if err != nil || !info.IsDir() {
			log.Warn("模板目录不可用", zap.String("source", root.source), zap.String("dir", root.dir))
			continue
		}
		walkErr := filepath.WalkDir(root.dir, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if entry.IsDir() {
				if path != root.dir && strings.HasPrefix(entry.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(entry.Name()))
			if ext != ".yaml" && ext != ".yml" {
				return nil
			}
			fileInfo, statErr := entry.Info()
			if statErr != nil {
				return nil
			}
			rel, relErr := filepath.Rel(root.dir, path)
			if relErr != nil {
				return nil
			}
			files = append(files, rootFile{
				source: root.source,
				abs:    path,
				rel:    rel,
				size:   fileInfo.Size(),
				mod:    fileInfo.ModTime().UnixNano(),
			})
			return nil
		})
		if walkErr != nil {
			log.Warn("遍历模板目录失败", zap.String("source", root.source), zap.Error(walkErr))
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].abs < files[j].abs })
	return files
}

// fingerprintOf 依据路径、大小与修改时间生成指纹，用于判断缓存是否失效。
func fingerprintOf(files []rootFile) string {
	hasher := fnv.New64a()
	for _, file := range files {
		_, _ = fmt.Fprintf(hasher, "%s|%d|%d\n", filepath.ToSlash(file.abs), file.size, file.mod)
	}
	return fmt.Sprintf("%x", hasher.Sum64())
}

func parseFile(file rootFile) *Template {
	data, err := os.ReadFile(file.abs)
	if err != nil {
		return nil
	}
	var doc yamlDoc
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil
	}
	doc.ID = strings.TrimSpace(doc.ID)
	if doc.ID == "" {
		return nil
	}

	parts := strings.Split(filepath.ToSlash(file.rel), "/")
	templateType := "http"
	category := "custom"
	if file.source == "official" {
		category = "root"
		if len(parts) > 1 {
			templateType = parts[0]
			category = templateType
		}
		if len(parts) > 2 {
			category = parts[1]
		}
	}

	name := strings.TrimSpace(doc.Info.Name)
	if name == "" {
		name = doc.ID
	}
	severity := strings.ToLower(strings.TrimSpace(doc.Info.Severity))
	if severity == "" {
		severity = "unknown"
	}
	tags := normalizeList(doc.Info.Tags)
	cweList := normalizeList(doc.Info.Classification.CWEID)
	cwe := ""
	if len(cweList) > 0 {
		cwe = strings.ToUpper(cweList[0])
	} else {
		cwe = deriveCWEFromTags(tags)
	}

	return &Template{
		Key:         file.source + ":" + doc.ID,
		ID:          doc.ID,
		Name:        name,
		Source:      file.source,
		Type:        templateType,
		Category:    category,
		Severity:    severity,
		Author:      strings.Join(normalizeList(doc.Info.Author), ", "),
		Description: strings.TrimSpace(doc.Info.Description),
		Tags:        tags,
		CWE:         cwe,
		CVSS:        doc.Info.Classification.CVSSScore,
		Path:        filepath.ToSlash(file.rel),
		File:        file.abs,
	}
}

// normalizeList 兼容 YAML 中的字符串、逗号分隔字符串与序列三种写法。
func normalizeList(value any) []string {
	var raw []string
	switch v := value.(type) {
	case string:
		raw = strings.Split(v, ",")
	case []string:
		raw = v
	case []any:
		for _, item := range v {
			if text, ok := item.(string); ok {
				raw = append(raw, text)
			}
		}
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		text := strings.TrimSpace(item)
		if text == "" {
			continue
		}
		key := strings.ToLower(text)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, text)
	}
	return out
}

func deriveCWEFromTags(tags []string) string {
	for _, tag := range tags {
		lower := strings.ToLower(tag)
		if strings.HasPrefix(lower, "cwe-") {
			return strings.ToUpper(tag)
		}
	}
	return ""
}

func newIndex(entries []*Template) *Index {
	idx := &Index{
		entries: entries,
		byKey:   make(map[string]*Template, len(entries)),
		byID:    make(map[string][]*Template, len(entries)),
	}
	sourceCounts := make(map[string]int)
	typeCounts := make(map[string]int)
	severityCounts := make(map[string]int)
	tagCounts := make(map[string]int)

	for _, entry := range entries {
		idx.byKey[entry.Key] = entry
		idx.byID[entry.ID] = append(idx.byID[entry.ID], entry)
		sourceCounts[entry.Source]++
		typeCounts[entry.Type]++
		severityCounts[entry.Severity]++
		for _, tag := range entry.Tags {
			tagCounts[strings.ToLower(tag)]++
		}
	}

	sort.SliceStable(entries, func(i, j int) bool {
		left, right := entries[i], entries[j]
		if severityRank(left.Severity) != severityRank(right.Severity) {
			return severityRank(left.Severity) > severityRank(right.Severity)
		}
		if left.Source != right.Source {
			return left.Source == "custom"
		}
		return strings.ToLower(left.ID) < strings.ToLower(right.ID)
	})

	tags := make([]TagCount, 0, len(tagCounts))
	for name, count := range tagCounts {
		tags = append(tags, TagCount{Name: name, Count: count})
	}
	sort.Slice(tags, func(i, j int) bool {
		if tags[i].Count != tags[j].Count {
			return tags[i].Count > tags[j].Count
		}
		return tags[i].Name < tags[j].Name
	})
	if len(tags) > 150 {
		tags = tags[:150]
	}

	idx.facets = Facets{
		Total:      len(entries),
		Sources:    sourceCounts,
		Types:      typeCounts,
		Severities: severityCounts,
		Tags:       tags,
	}
	return idx
}

func severityRank(severity string) int {
	switch strings.ToLower(severity) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

// Search 按条件过滤并分页，返回的 Facets 与条目范围无关。
func (i *Index) Search(query Query) Result {
	if query.Page < 1 {
		query.Page = 1
	}
	if query.PageSize < 1 {
		query.PageSize = 20
	}
	if query.PageSize > 100 {
		query.PageSize = 100
	}

	source := strings.ToLower(strings.TrimSpace(query.Source))
	templateType := strings.ToLower(strings.TrimSpace(query.Type))
	search := strings.ToLower(strings.TrimSpace(query.Search))
	severities := make(map[string]struct{}, len(query.Severities))
	for _, severity := range query.Severities {
		severities[strings.ToLower(strings.TrimSpace(severity))] = struct{}{}
	}
	tags := make(map[string]struct{}, len(query.Tags))
	for _, tag := range query.Tags {
		tags[strings.ToLower(strings.TrimSpace(tag))] = struct{}{}
	}

	matched := make([]*Template, 0, 64)
	for _, entry := range i.entries {
		if source != "" && entry.Source != source {
			continue
		}
		if templateType != "" && entry.Type != templateType {
			continue
		}
		if len(severities) > 0 {
			if _, ok := severities[entry.Severity]; !ok {
				continue
			}
		}
		if len(tags) > 0 && !matchAnyTag(entry.Tags, tags) {
			continue
		}
		if search != "" && !matchSearch(entry, search) {
			continue
		}
		matched = append(matched, entry)
	}

	total := len(matched)
	start := (query.Page - 1) * query.PageSize
	if start > total {
		start = total
	}
	end := start + query.PageSize
	if end > total {
		end = total
	}
	return Result{
		Data:     matched[start:end],
		Total:    total,
		Page:     query.Page,
		PageSize: query.PageSize,
		Facets:   i.facets,
	}
}

func matchAnyTag(entryTags []string, wanted map[string]struct{}) bool {
	for _, tag := range entryTags {
		if _, ok := wanted[strings.ToLower(tag)]; ok {
			return true
		}
	}
	return false
}

func matchSearch(entry *Template, search string) bool {
	if strings.Contains(strings.ToLower(entry.ID), search) ||
		strings.Contains(strings.ToLower(entry.Name), search) ||
		strings.Contains(strings.ToLower(entry.Description), search) ||
		strings.Contains(strings.ToLower(entry.Author), search) ||
		strings.Contains(strings.ToLower(entry.Path), search) {
		return true
	}
	for _, tag := range entry.Tags {
		if strings.Contains(strings.ToLower(tag), search) {
			return true
		}
	}
	return false
}

// Resolve 将模板键解析为文件路径，并区分不存在与非 HTTP 类型。
func (i *Index) Resolve(keys []string) (files []string, invalid []string, nonHTTP []string) {
	seen := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		entry, ok := i.byKey[key]
		if !ok {
			invalid = append(invalid, key)
			continue
		}
		if entry.Type != "http" {
			nonHTTP = append(nonHTTP, key)
			continue
		}
		files = append(files, entry.File)
	}
	return files, invalid, nonHTTP
}

// LookupByID 按模板 ID 查找，优先返回自定义模板。
func (i *Index) LookupByID(id string) (*Template, bool) {
	list := i.byID[id]
	if len(list) == 0 {
		return nil, false
	}
	for _, entry := range list {
		if entry.Source == "custom" {
			return entry, true
		}
	}
	return list[0], true
}

// Count 返回索引中的模板总数。
func (i *Index) Count() int {
	return len(i.entries)
}

// SourceCount 返回指定来源的模板数量。
func (i *Index) SourceCount(source string) int {
	return i.facets.Sources[source]
}

func loadCache(path, fingerprint string, log *zap.Logger) ([]*Template, bool) {
	if path == "" {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var cache cacheFile
	if err := json.Unmarshal(data, &cache); err != nil {
		log.Warn("模板索引缓存解析失败，将重新构建", zap.Error(err))
		return nil, false
	}
	if cache.Version != cacheVersion || cache.Fingerprint != fingerprint || len(cache.Entries) == 0 {
		return nil, false
	}
	entries := make([]*Template, 0, len(cache.Entries))
	for _, item := range cache.Entries {
		if item == nil || item.ID == "" {
			continue
		}
		entry := item.Template
		entry.File = item.File
		entries = append(entries, &entry)
	}
	if len(entries) == 0 {
		return nil, false
	}
	return entries, true
}

func saveCache(path, fingerprint string, entries []*Template, log *zap.Logger) {
	if path == "" {
		return
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Warn("创建模板索引缓存目录失败", zap.Error(err))
		return
	}
	cached := make([]*cacheEntry, 0, len(entries))
	for _, entry := range entries {
		cached = append(cached, &cacheEntry{Template: *entry, File: entry.File})
	}
	data, err := json.Marshal(cacheFile{Version: cacheVersion, Fingerprint: fingerprint, Entries: cached})
	if err != nil {
		log.Warn("序列化模板索引缓存失败", zap.Error(err))
		return
	}
	temp, err := os.CreateTemp(dir, "templates-index-*.tmp")
	if err != nil {
		log.Warn("创建模板索引缓存文件失败", zap.Error(err))
		return
	}
	tempPath := temp.Name()
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		_ = os.Remove(tempPath)
		log.Warn("写入模板索引缓存失败", zap.Error(err))
		return
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempPath)
		log.Warn("关闭模板索引缓存文件失败", zap.Error(err))
		return
	}
	if err := os.Rename(tempPath, path); err != nil {
		_ = os.Remove(tempPath)
		log.Warn("替换模板索引缓存失败", zap.Error(err))
	}
}
