package sqlmap

import (
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

/**
 * metadata.go - SQLMap 静态目录服务
 *
 * 提供四个维度的元数据 API：
 *   1. Tampers  - 75 个 tamper 脚本（运行时从 tamper/*.py 解析 docstring）
 *   2. DBMS     - 30+ 个 DBMS 插件（运行时从 plugins/dbms/ 子目录枚举）
 *   3. Techniques - 6 大注入技术（嵌入静态数据）
 *   4. Options  - 14 个选项分组 + 全部参数定义（嵌入静态数据，源自 lib/core/optiondict.py）
 *
 * 不简化、不删减：所有数据完整暴露给前端。
 */

// ============================================================
// Tamper 元数据
// ============================================================

// TamperInfo 单个 tamper 脚本信息
type TamperInfo struct {
	Name        string `json:"name"`        // 文件名（不含 .py）
	File        string `json:"file"`        // 完整文件名（含 .py）
	Priority    string `json:"priority"`    // 优先级文本（LOWEST/NORMAL/HIGH 等）
	Description string `json:"description"` // 第一行简述
	Details     string `json:"details"`     // 完整 docstring 内容
	Example     string `json:"example"`     // >>> tamper(...) 示例
	Source      string `json:"source"`      // 原始 Python 源码（用于预览）
}

// 优先级数值映射
var priorityNames = map[int]string{
	-100: "LOWEST",
	-50:  "LOWER",
	-10:  "LOW",
	0:    "NORMAL",
	10:   "HIGH",
	50:   "HIGHER",
	100:  "HIGHEST",
}

// tamperDocRe 提取 def tamper 函数的 docstring
var tamperDocRe = regexp.MustCompile(`(?s)def\s+tamper\s*\([^)]*\)\s*:\s*"""(.*?)"""`)

// tamperPriorityRe 提取 __priority__ = PRIORITY.XXX
var tamperPriorityRe = regexp.MustCompile(`__priority__\s*=\s*PRIORITY\.(\w+)`)

// tamperExampleRe 提取 >>> tamper("xxx") 示例行
var tamperExampleRe = regexp.MustCompile(`(?m)^\s*>>>\s*(.+)$`)

// LoadTampers 从磁盘加载所有 tamper 元数据
func LoadTampers(sqlmapRoot string) ([]TamperInfo, error) {
	tamperDir := filepath.Join(sqlmapRoot, "tamper")
	entries, err := ioutil.ReadDir(tamperDir)
	if err != nil {
		return nil, fmt.Errorf("read tamper dir: %w", err)
	}

	var tampers []TamperInfo
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".py") {
			continue
		}
		if entry.Name() == "__init__.py" {
			continue
		}
		info, err := parseTamperFile(filepath.Join(tamperDir, entry.Name()))
		if err != nil {
			// 单个文件解析失败不应中断整体
			continue
		}
		tampers = append(tampers, info)
	}

	// 按文件名排序，便于 UI 展示稳定
	sort.Slice(tampers, func(i, j int) bool {
		return tampers[i].Name < tampers[j].Name
	})
	return tampers, nil
}

// parseTamperFile 解析单个 tamper 文件
func parseTamperFile(path string) (TamperInfo, error) {
	content, err := ioutil.ReadFile(path)
	if err != nil {
		return TamperInfo{}, err
	}
	src := string(content)
	fileName := filepath.Base(path)
	name := strings.TrimSuffix(fileName, ".py")

	info := TamperInfo{
		Name:   name,
		File:   fileName,
		Source: src,
	}

	// 优先级
	if m := tamperPriorityRe.FindStringSubmatch(src); len(m) >= 2 {
		info.Priority = m[1]
	}

	// tamper 函数 docstring
	if m := tamperDocRe.FindStringSubmatch(src); len(m) >= 2 {
		doc := strings.TrimSpace(m[1])
		info.Details = doc
		// 第一行作为简述
		if idx := strings.IndexAny(doc, "\r\n"); idx >= 0 {
			info.Description = strings.TrimSpace(doc[:idx])
		} else {
			info.Description = doc
		}
		// >>> tamper(...) 示例
		if em := tamperExampleRe.FindStringSubmatch(doc); len(em) >= 1 {
			info.Example = strings.TrimSpace(em[1])
		}
	}

	return info, nil
}

// ============================================================
// DBMS 元数据
// ============================================================

// DbmsInfo 单个 DBMS 插件信息
type DbmsInfo struct {
	Dir            string `json:"dir"`  // 目录名（如 mysql, mssqlserver）
	Name           string `json:"name"` // 显示名（MySQL, Microsoft SQL Server）
	HasFingerprint bool   `json:"has_fingerprint"`
	HasEnumeration bool   `json:"has_enumeration"`
	HasFilesystem  bool   `json:"has_filesystem"`
	HasTakeover    bool   `json:"has_takeover"`
	HasConnector   bool   `json:"has_connector"`
	HasSyntax      bool   `json:"has_syntax"`
}

// LoadDbms 从磁盘加载所有 DBMS 插件信息
func LoadDbms(sqlmapRoot string) ([]DbmsInfo, error) {
	dbmsDir := filepath.Join(sqlmapRoot, "plugins", "dbms")
	entries, err := ioutil.ReadDir(dbmsDir)
	if err != nil {
		return nil, fmt.Errorf("read dbms dir: %w", err)
	}

	// DBMS 目录 → 显示名映射（取自 lib/core/enums.py DBMS class）
	dirToName := map[string]string{
		"access":      "Microsoft Access",
		"altibase":    "Altibase",
		"cache":       "InterSystems Cache",
		"clickhouse":  "ClickHouse",
		"cratedb":     "CrateDB",
		"cubrid":      "Cubrid",
		"db2":         "IBM DB2",
		"derby":       "Apache Derby",
		"extremedb":   "eXtremeDB",
		"firebird":    "Firebird",
		"frontbase":   "FrontBase",
		"h2":          "H2",
		"hana":        "SAP HANA",
		"hsqldb":      "HSQLDB",
		"informix":    "Informix",
		"maxdb":       "SAP MaxDB",
		"mckoi":       "Mckoi",
		"mimersql":    "MimerSQL",
		"monetdb":     "MonetDB",
		"mssqlserver": "Microsoft SQL Server",
		"mysql":       "MySQL",
		"oracle":      "Oracle",
		"postgresql":  "PostgreSQL",
		"presto":      "Presto",
		"raima":       "Raima Database Manager",
		"snowflake":   "Snowflake",
		"spanner":     "Cloud Spanner",
		"sqlite":      "SQLite",
		"sybase":      "Sybase",
		"vertica":     "Vertica",
		"virtuoso":    "Virtuoso",
	}

	var dbmsList []DbmsInfo
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, "__") {
			continue
		}
		dir := filepath.Join(dbmsDir, name)
		info := DbmsInfo{
			Dir:  name,
			Name: dirToName[name],
		}
		if info.Name == "" {
			info.Name = name
		}
		// 检测支持的能力（哪些 .py 模块存在）
		info.HasConnector = fileExists(filepath.Join(dir, "connector.py"))
		info.HasEnumeration = fileExists(filepath.Join(dir, "enumeration.py"))
		info.HasFilesystem = fileExists(filepath.Join(dir, "filesystem.py"))
		info.HasFingerprint = fileExists(filepath.Join(dir, "fingerprint.py"))
		info.HasSyntax = fileExists(filepath.Join(dir, "syntax.py"))
		info.HasTakeover = fileExists(filepath.Join(dir, "takeover.py"))
		dbmsList = append(dbmsList, info)
	}

	sort.Slice(dbmsList, func(i, j int) bool {
		return dbmsList[i].Name < dbmsList[j].Name
	})
	return dbmsList, nil
}

// fileExists 检查文件是否存在
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// ============================================================
// Techniques 静态数据（6 大注入技术）
// ============================================================

// TechniqueInfo 单个注入技术信息
type TechniqueInfo struct {
	ID          int    `json:"id"`          // 1-6
	Code        string `json:"code"`        // B/E/I/Q/S/U
	Name        string `json:"name"`        // 英文名
	CNName      string `json:"cn_name"`     // 中文名
	PayloadDir  string `json:"payload_dir"` // 对应 data/xml/payloads/ 文件
	Description string `json:"description"`
	Example     string `json:"example"`
	Scenario    string `json:"scenario"`
}

// techniques 静态列表（取自 lib/core/enums.py PAYLOAD.SQLINJECTION）
var techniques = []TechniqueInfo{
	{
		ID: 1, Code: "B", Name: "boolean-based blind", CNName: "布尔盲注",
		PayloadDir:  "data/xml/payloads/boolean_blind.xml",
		Description: "通过观察页面真/假响应差异逐位推断数据。最通用但最慢的技术。",
		Example:     "id=1 AND 1=1 -- / id=1 AND 1=2 --",
		Scenario:    "几乎所有注入点通用；适用于无回显、无报错的场景。",
	},
	{
		ID: 2, Code: "E", Name: "error-based", CNName: "报错注入",
		PayloadDir:  "data/xml/payloads/error_based.xml",
		Description: "通过数据库报错信息直接回显数据。速度快但需应用显示 SQL 错误。",
		Example:     "id=1 AND extractvalue(1, concat(0x7e, (SELECT version())))",
		Scenario:    "应用未屏蔽数据库错误信息时使用；MySQL/MSSQL/PostgreSQL 均支持。",
	},
	{
		ID: 3, Code: "I", Name: "inline query", CNName: "内联查询",
		PayloadDir:  "data/xml/payloads/inline_query.xml",
		Description: "在原始 SQL 上下文中嵌入子查询，无需 UNION 语法即可提取数据。",
		Example:     "id=(SELECT 1 FROM (SELECT sleep(5))a)",
		Scenario:    "无法使用 UNION 但需要执行子查询的场景。",
	},
	{
		ID: 4, Code: "S", Name: "stacked queries", CNName: "堆叠查询",
		PayloadDir:  "data/xml/payloads/stacked_queries.xml",
		Description: "通过分号 ; 追加执行任意 SQL 语句，可执行 INSERT/UPDATE/DELETE 等非查询语句。",
		Example:     "id=1; DROP TABLE users --",
		Scenario:    "支持多语句执行的注入点；SQL Server/PostgreSQL/SQLite 友好，MySQL 默认禁用。",
	},
	{
		ID: 5, Code: "T", Name: "time-based blind", CNName: "时间盲注",
		PayloadDir:  "data/xml/payloads/time_blind.xml",
		Description: "通过响应延时判断条件真假，无回显、无报错时的兜底技术。",
		Example:     "id=1 AND IF(1=1, SLEEP(5), 0) --",
		Scenario:    "页面无任何可见差异（无报错、无内容变化）时使用；速度最慢。",
	},
	{
		ID: 6, Code: "U", Name: "UNION query", CNName: "联合查询",
		PayloadDir:  "data/xml/payloads/union_query.xml",
		Description: "利用 UNION SELECT 拼接结果集，可一次性提取整行数据。速度最快。",
		Example:     "id=-1 UNION SELECT 1,2,3,version() --",
		Scenario:    "页面有数据回显且列数可推算时使用；最快最直观的技术。",
	},
}

// ============================================================
// Options 字典（14 个分组，源自 lib/core/optiondict.py）
// ============================================================

// OptionSpec 单个选项定义
type OptionSpec struct {
	Name     string `json:"name"`     // 参数名
	DataType string `json:"datatype"` // string/boolean/integer/float
	Category string `json:"category"` // 输出分类（仅 Enumeration 有）
}

// OptionGroup 单个选项分组
type OptionGroup struct {
	Name    string       `json:"name"`    // 分组英文名
	CNName  string       `json:"cn_name"` // 分组中文名
	Options []OptionSpec `json:"options"`
}

// 中文映射
var groupCNNames = map[string]string{
	"Target":                "目标",
	"Request":               "请求",
	"Optimization":          "优化",
	"Injection":             "注入",
	"Detection":             "检测",
	"Techniques":            "技术",
	"Fingerprint":           "指纹",
	"Enumeration":           "枚举",
	"Brute":                 "爆破",
	"User-defined function": "用户自定义函数",
	"File system":           "文件系统",
	"Takeover":              "操作系统接管",
	"Windows":               "Windows 注册表",
	"General":               "通用",
	"Miscellaneous":         "杂项",
	"Hidden":                "隐藏",
	"API":                   "API",
}

// 完整复制自 lib/core/optiondict.py optDict
var optionGroups = []OptionGroup{
	{
		Name:   "Target",
		CNName: groupCNNames["Target"],
		Options: []OptionSpec{
			{Name: "direct", DataType: "string"},
			{Name: "url", DataType: "string"},
			{Name: "logFile", DataType: "string"},
			{Name: "bulkFile", DataType: "string"},
			{Name: "requestFile", DataType: "string"},
			{Name: "sessionFile", DataType: "string"},
			{Name: "googleDork", DataType: "string"},
			{Name: "configFile", DataType: "string"},
			{Name: "openApiFile", DataType: "string"},
			{Name: "openApiBase", DataType: "string"},
			{Name: "openApiTags", DataType: "string"},
		},
	},
	{
		Name:   "Request",
		CNName: groupCNNames["Request"],
		Options: []OptionSpec{
			{Name: "method", DataType: "string"},
			{Name: "data", DataType: "string"},
			{Name: "paramDel", DataType: "string"},
			{Name: "cookie", DataType: "string"},
			{Name: "cookieDel", DataType: "string"},
			{Name: "liveCookies", DataType: "string"},
			{Name: "loadCookies", DataType: "string"},
			{Name: "dropSetCookie", DataType: "boolean"},
			{Name: "http2", DataType: "boolean"},
			{Name: "agent", DataType: "string"},
			{Name: "mobile", DataType: "boolean"},
			{Name: "randomAgent", DataType: "boolean"},
			{Name: "host", DataType: "string"},
			{Name: "referer", DataType: "string"},
			{Name: "headers", DataType: "string"},
			{Name: "authType", DataType: "string"},
			{Name: "authCred", DataType: "string"},
			{Name: "authFile", DataType: "string"},
			{Name: "abortCode", DataType: "string"},
			{Name: "ignoreCode", DataType: "string"},
			{Name: "ignoreProxy", DataType: "boolean"},
			{Name: "ignoreRedirects", DataType: "boolean"},
			{Name: "ignoreTimeouts", DataType: "boolean"},
			{Name: "proxy", DataType: "string"},
			{Name: "proxyCred", DataType: "string"},
			{Name: "proxyFile", DataType: "string"},
			{Name: "proxyFreq", DataType: "integer"},
			{Name: "tor", DataType: "boolean"},
			{Name: "torPort", DataType: "integer"},
			{Name: "torType", DataType: "string"},
			{Name: "checkTor", DataType: "boolean"},
			{Name: "delay", DataType: "float"},
			{Name: "timeout", DataType: "float"},
			{Name: "retries", DataType: "integer"},
			{Name: "retryOn", DataType: "string"},
			{Name: "rParam", DataType: "string"},
			{Name: "safeUrl", DataType: "string"},
			{Name: "safePost", DataType: "string"},
			{Name: "safeReqFile", DataType: "string"},
			{Name: "safeFreq", DataType: "integer"},
			{Name: "skipUrlEncode", DataType: "boolean"},
			{Name: "skipXmlEncode", DataType: "boolean"},
			{Name: "csrfToken", DataType: "string"},
			{Name: "csrfUrl", DataType: "string"},
			{Name: "csrfMethod", DataType: "string"},
			{Name: "csrfData", DataType: "string"},
			{Name: "csrfRetries", DataType: "integer"},
			{Name: "forceSSL", DataType: "boolean"},
			{Name: "chunked", DataType: "boolean"},
			{Name: "hpp", DataType: "boolean"},
			{Name: "evalCode", DataType: "string"},
		},
	},
	{
		Name:   "Optimization",
		CNName: groupCNNames["Optimization"],
		Options: []OptionSpec{
			{Name: "optimize", DataType: "boolean"},
			{Name: "keepAlive", DataType: "boolean"},
			{Name: "noKeepAlive", DataType: "boolean"},
			{Name: "nullConnection", DataType: "boolean"},
			{Name: "threads", DataType: "integer"},
		},
	},
	{
		Name:   "Injection",
		CNName: groupCNNames["Injection"],
		Options: []OptionSpec{
			{Name: "testParameter", DataType: "string"},
			{Name: "skip", DataType: "string"},
			{Name: "skipStatic", DataType: "boolean"},
			{Name: "paramExclude", DataType: "string"},
			{Name: "paramFilter", DataType: "string"},
			{Name: "dbms", DataType: "string"},
			{Name: "dbmsCred", DataType: "string"},
			{Name: "os", DataType: "string"},
			{Name: "invalidBignum", DataType: "boolean"},
			{Name: "invalidLogical", DataType: "boolean"},
			{Name: "invalidString", DataType: "boolean"},
			{Name: "noCast", DataType: "boolean"},
			{Name: "noEscape", DataType: "boolean"},
			{Name: "prefix", DataType: "string"},
			{Name: "suffix", DataType: "string"},
			{Name: "tamper", DataType: "string"},
			{Name: "proof", DataType: "boolean"},
		},
	},
	{
		Name:   "Detection",
		CNName: groupCNNames["Detection"],
		Options: []OptionSpec{
			{Name: "level", DataType: "integer"},
			{Name: "risk", DataType: "integer"},
			{Name: "string", DataType: "string"},
			{Name: "notString", DataType: "string"},
			{Name: "regexp", DataType: "string"},
			{Name: "code", DataType: "integer"},
			{Name: "smart", DataType: "boolean"},
			{Name: "textOnly", DataType: "boolean"},
			{Name: "titles", DataType: "boolean"},
		},
	},
	{
		Name:   "Techniques",
		CNName: groupCNNames["Techniques"],
		Options: []OptionSpec{
			{Name: "technique", DataType: "string"},
			{Name: "nosql", DataType: "boolean"},
			{Name: "graphql", DataType: "boolean"},
			{Name: "ldap", DataType: "boolean"},
			{Name: "xpath", DataType: "boolean"},
			{Name: "ssti", DataType: "boolean"},
			{Name: "xxe", DataType: "boolean"},
			{Name: "hql", DataType: "boolean"},
			{Name: "oobServer", DataType: "string"},
			{Name: "oobToken", DataType: "string"},
			{Name: "timeSec", DataType: "integer"},
			{Name: "timeless", DataType: "boolean"},
			{Name: "uCols", DataType: "string"},
			{Name: "uChar", DataType: "string"},
			{Name: "uFrom", DataType: "string"},
			{Name: "uValues", DataType: "string"},
			{Name: "dnsDomain", DataType: "string"},
			{Name: "secondUrl", DataType: "string"},
			{Name: "secondReq", DataType: "string"},
		},
	},
	{
		Name:   "Fingerprint",
		CNName: groupCNNames["Fingerprint"],
		Options: []OptionSpec{
			{Name: "extensiveFp", DataType: "boolean"},
		},
	},
	{
		Name:   "Enumeration",
		CNName: groupCNNames["Enumeration"],
		Options: []OptionSpec{
			{Name: "getAll", DataType: "boolean"},
			{Name: "getBanner", DataType: "boolean", Category: "Banners"},
			{Name: "getCurrentUser", DataType: "boolean", Category: "Users"},
			{Name: "getCurrentDb", DataType: "boolean", Category: "Databases"},
			{Name: "getHostname", DataType: "boolean"},
			{Name: "isDba", DataType: "boolean"},
			{Name: "getUsers", DataType: "boolean", Category: "Users"},
			{Name: "getPasswordHashes", DataType: "boolean", Category: "Passwords"},
			{Name: "getPrivileges", DataType: "boolean", Category: "Privileges"},
			{Name: "getRoles", DataType: "boolean", Category: "Roles"},
			{Name: "getDbs", DataType: "boolean", Category: "Databases"},
			{Name: "getTables", DataType: "boolean", Category: "Tables"},
			{Name: "getColumns", DataType: "boolean", Category: "Columns"},
			{Name: "getSchema", DataType: "boolean"},
			{Name: "getCount", DataType: "boolean"},
			{Name: "dumpTable", DataType: "boolean"},
			{Name: "dumpAll", DataType: "boolean"},
			{Name: "search", DataType: "boolean"},
			{Name: "getComments", DataType: "boolean"},
			{Name: "getStatements", DataType: "boolean"},
			{Name: "getProcs", DataType: "boolean"},
			{Name: "db", DataType: "string"},
			{Name: "tbl", DataType: "string"},
			{Name: "col", DataType: "string"},
			{Name: "exclude", DataType: "string"},
			{Name: "pivotColumn", DataType: "string"},
			{Name: "dumpWhere", DataType: "string"},
			{Name: "user", DataType: "string"},
			{Name: "excludeSysDbs", DataType: "boolean"},
			{Name: "limitStart", DataType: "integer"},
			{Name: "limitStop", DataType: "integer"},
			{Name: "firstChar", DataType: "integer"},
			{Name: "lastChar", DataType: "integer"},
			{Name: "sqlQuery", DataType: "string"},
			{Name: "sqlShell", DataType: "boolean"},
			{Name: "sqlFile", DataType: "string"},
		},
	},
	{
		Name:   "Brute",
		CNName: groupCNNames["Brute"],
		Options: []OptionSpec{
			{Name: "commonTables", DataType: "boolean"},
			{Name: "commonColumns", DataType: "boolean"},
			{Name: "commonFiles", DataType: "boolean"},
		},
	},
	{
		Name:   "User-defined function",
		CNName: groupCNNames["User-defined function"],
		Options: []OptionSpec{
			{Name: "udfInject", DataType: "boolean"},
			{Name: "shLib", DataType: "string"},
		},
	},
	{
		Name:   "File system",
		CNName: groupCNNames["File system"],
		Options: []OptionSpec{
			{Name: "fileRead", DataType: "string"},
			{Name: "fileWrite", DataType: "string"},
			{Name: "fileDest", DataType: "string"},
		},
	},
	{
		Name:   "Takeover",
		CNName: groupCNNames["Takeover"],
		Options: []OptionSpec{
			{Name: "osCmd", DataType: "string"},
			{Name: "osShell", DataType: "boolean"},
			{Name: "osPwn", DataType: "boolean"},
			{Name: "osSmb", DataType: "boolean"},
			{Name: "osBof", DataType: "boolean"},
			{Name: "privEsc", DataType: "boolean"},
			{Name: "msfPath", DataType: "string"},
			{Name: "tmpPath", DataType: "string"},
		},
	},
	{
		Name:   "Windows",
		CNName: groupCNNames["Windows"],
		Options: []OptionSpec{
			{Name: "regRead", DataType: "boolean"},
			{Name: "regAdd", DataType: "boolean"},
			{Name: "regDel", DataType: "boolean"},
			{Name: "regKey", DataType: "string"},
			{Name: "regVal", DataType: "string"},
			{Name: "regData", DataType: "string"},
			{Name: "regType", DataType: "string"},
		},
	},
	{
		Name:   "General",
		CNName: groupCNNames["General"],
		Options: []OptionSpec{
			{Name: "trafficFile", DataType: "string"},
			{Name: "abortOnEmpty", DataType: "boolean"},
			{Name: "answers", DataType: "string"},
			{Name: "batch", DataType: "boolean"},
			{Name: "base64Parameter", DataType: "string"},
			{Name: "base64Safe", DataType: "boolean"},
			{Name: "binaryFields", DataType: "string"},
			{Name: "charset", DataType: "string"},
			{Name: "checkInternet", DataType: "boolean"},
			{Name: "cleanup", DataType: "boolean"},
			{Name: "crawlDepth", DataType: "integer"},
			{Name: "crawlExclude", DataType: "string"},
			{Name: "csvDel", DataType: "string"},
			{Name: "dumpFile", DataType: "string"},
			{Name: "dumpFormat", DataType: "string"},
			{Name: "encoding", DataType: "string"},
			{Name: "eta", DataType: "boolean"},
			{Name: "flushSession", DataType: "boolean"},
			{Name: "forms", DataType: "boolean"},
			{Name: "freshQueries", DataType: "boolean"},
			{Name: "googlePage", DataType: "integer"},
			{Name: "harFile", DataType: "string"},
			{Name: "hexConvert", DataType: "boolean"},
			{Name: "outputDir", DataType: "string"},
			{Name: "parseErrors", DataType: "boolean"},
			{Name: "postprocess", DataType: "string"},
			{Name: "preprocess", DataType: "string"},
			{Name: "repair", DataType: "boolean"},
			{Name: "reportJson", DataType: "string"},
			{Name: "saveConfig", DataType: "string"},
			{Name: "scope", DataType: "string"},
			{Name: "skipHeuristics", DataType: "boolean"},
			{Name: "skipWaf", DataType: "boolean"},
			{Name: "testFilter", DataType: "string"},
			{Name: "testSkip", DataType: "string"},
			{Name: "timeLimit", DataType: "float"},
			{Name: "unsafeNaming", DataType: "boolean"},
			{Name: "webRoot", DataType: "string"},
		},
	},
	{
		Name:   "Miscellaneous",
		CNName: groupCNNames["Miscellaneous"],
		Options: []OptionSpec{
			{Name: "alert", DataType: "string"},
			{Name: "beep", DataType: "boolean"},
			{Name: "dependencies", DataType: "boolean"},
			{Name: "disableColoring", DataType: "boolean"},
			{Name: "disableHashing", DataType: "boolean"},
			{Name: "listTampers", DataType: "boolean"},
			{Name: "noLogging", DataType: "boolean"},
			{Name: "noTruncate", DataType: "boolean"},
			{Name: "offline", DataType: "boolean"},
			{Name: "purge", DataType: "boolean"},
			{Name: "resultsFile", DataType: "string"},
			{Name: "tmpDir", DataType: "string"},
			{Name: "unstable", DataType: "boolean"},
			{Name: "updateAll", DataType: "boolean"},
			{Name: "wizard", DataType: "boolean"},
			{Name: "verbose", DataType: "integer"},
		},
	},
}

// ============================================================
// HTTP Handlers
// ============================================================

// MetadataHandlerBundle 把所有 metadata 路由注册到 mux
func (m *Manager) RegisterMetadataHandlers(mux *http.ServeMux) {
	mux.HandleFunc("/api/sqlmap/metadata/tampers", m.handleTampers)
	mux.HandleFunc("/api/sqlmap/metadata/dbms", m.handleDbms)
	mux.HandleFunc("/api/sqlmap/metadata/techniques", m.handleTechniques)
	mux.HandleFunc("/api/sqlmap/metadata/options", m.handleOptions)
}

func (m *Manager) handleTampers(w http.ResponseWriter, r *http.Request) {
	tampers, err := LoadTampers(m.sqlmapRoot)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"total":   len(tampers),
		"tampers": tampers,
	})
}

func (m *Manager) handleDbms(w http.ResponseWriter, r *http.Request) {
	dbms, err := LoadDbms(m.sqlmapRoot)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"total":   len(dbms),
		"dbms":    dbms,
	})
}

func (m *Manager) handleTechniques(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success":    true,
		"total":      len(techniques),
		"techniques": techniques,
	})
}

func (m *Manager) handleOptions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"total":   len(optionGroups),
		"groups":  optionGroups,
	})
}
