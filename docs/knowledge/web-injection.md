# Web 注入攻击方式

一、高级 SQL 注入攻击方式1. 盲注类高级注入
布尔型盲注：页面只有两种返回状态（正常 / 错误），无报错回显，通过逐个猜字符、二分法遍历数据库名、表名、字段、数据。
时间型盲注：页面无状态差异，通过sleep()、benchmark()延时函数，根据页面响应延迟判断注入语句是否执行成功，适用于完全无回显场景。
DNS 带外注入（OOB 注入）：利用load_file、into outfile、MySQL 日志，把查询数据携带到攻击者 DNS/HTTP 服务器，解决无回显盲注效率极低问题。
HTTP 带外注入：通过 UDF、存储过程向外发起 HTTP 请求带出敏感数据。
2. 变形 & 宽字节类高级注入
宽字节注入：GBK、GB2312 编码下，%df%27吃掉转义反斜杠，绕过单引号转义过滤，常用于 PHP+MySQL 中文环境。
二次注入：恶意 Payload 先存入数据库无拦截，后续页面取出数据直接拼接 SQL 触发注入（存储型注入变种，常规扫描器极易漏报）。
堆叠注入：利用分号;执行多条 SQL 语句，增删改查、创建存储过程、UDF 提权。
异或 / 正则 / 报错多方式盲注：updatexml、extractvalues、floor 报错注入，利用 XML 函数报错爆出数据。
3. 高阶绕过注入
关键字双写绕过：selselectect、unionunion，正则只过滤单次关键字时可绕过。
大小写变形、URL 十六进制、Unicode 编码绕过 WAF。
注释符变形绕过：#、-- 、;%00、多行注释/*xxx*/、内联注释/*!50000select*/。
空格绕过注入：用%09、%0A、%0D、()、反引号替代空格绕过空格过滤。
HTTP 头注入：User-Agent、Referer、X-Forwarded-For、Cookie 注入，不在 GET/POST 参数中，常规扫描容易遗漏。
POST JSON 注入：JSON 键值、数组参数注入，WAF 大多只防护表单，容易被绕过。
4. 数据库高阶提权注入
UDF 自定义函数提权：上传.dll/.so库文件，创建系统命令执行函数，拿到服务器系统权限。
Mysql 存储过程注入、反弹 Shell 注入。
日志文件写入 Shell 注入：修改通用日志路径到网站根目录，写入 SQL 语句一句话木马。
堆叠注入写 WebShell、利用慢查询日志写入木马。
MariaDB 插件提权注入。
5. 特殊场景 SQL 注入
Order By、Group By、Limit 偏移注入：无法使用 union 时，通过排序、分页偏移遍历表数据。
INSERT/UPDATE/DELETE 写入型注入：注册、修改资料、评论等写入场景注入。
NoSQL 注入（MongoDB、Redis）：JSON 运算符注入、\(ne、\)or 绕过权限查询。
二、高级 XSS 攻击方式

DOM 型 XSS（最难防御、扫描器极易漏报）
前端直接从 URL、hash、localStorage 取值渲染页面，不经过后端存储过滤，后端 WAF 无法拦截。
衍生：Hash 锚点 XSS、前端路由 XSS、SPA 单页应用 XSS。


存储型 XSS 高阶利用


窃取 Cookie、Session、JWT、localStorage 全部凭证；
伪造表单批量钓鱼、劫持管理员操作；
结合 CSRF 一键越权添加管理员账号；
浏览器 API 窃取摄像头、地理位置、剪贴板信息。


编码变形绕过 XSS 过滤
URL 编码、HTML 实体编码、JS 十六进制 / Unicode 编码、Base64 编码绕过前端过滤；
SVG、MathML、Flash、PDF 内嵌 XSS；
Mutation XSS（突变 XSS）：浏览器 HTML 解析重构绕过 WAF 正则过滤。


CSP 绕过 XSS
CSP 内容安全策略开启后常规脚本无法执行，通过：


错误配置的unsafe-inline、unsafe-eval绕过；
第三方可信域名引入恶意脚本、JSONP 劫持绕过；
上传 SVG 恶意文件触发 XSS。

XS-Leaks（XSS 侧信道信息泄露）
没有完整脚本执行权限时，通过跨域资源加载、错误状态码、响应耗时暴力遍历用户隐私数据。
三、高级命令 / 代码注入（RCE 远程代码执行）

无回显命令注入
利用 DNS、HTTP、ICMP 带外数据带出执行结果，看不到页面返回即可拿到服务器敏感信息。


分隔符变形绕过注入
&、&&、|、||、;、换行%0A、制表符%09、反引号``、$()嵌套命令执行。


空格过滤高阶绕过
${IFS}、<>、{}等符号替代空格，绕过空格黑名单。


通配符注入提权
*、?通配符绕过文件名、命令关键字过滤，实现系统命令执行。


模板注入 SSTI（高阶代码注入）
Python (Flask/Jinja2)、Java (Thymeleaf)、Node (EJS)、PHP (Smarty) 模板注入，直接执行系统命令、读取服务器任意文件、反弹 Shell、横向渗透。
常见：{{class.base.subclasses()}} 载荷链式调用提权。


反序列化注入（顶级高危注入）


Java：Fastjson、Shiro、Jackson、JDK 原生反序列化，构造 POP 链无需参数可控即可 RCE；
PHP：原生序列化、Phar 反序列化、Session 反序列化、原生类触发命令执行；
Python：Pickle、YAML、jsonpickle 恶意序列化载荷远程代码执行；
特点：常规 WAF、参数过滤完全无效，属于业务数据流层面攻击，扫描器漏报率极高。
四、高级文件类注入攻击
文件上传高阶绕过注入

条件竞争上传：并发重复请求，在文件校验删除前执行恶意脚本；
.htaccess、.user.ini 配置文件注入，解析任意后缀为 PHP；
双后缀、点空格点、NTFS 备用数据流 ADS 绕过文件名过滤；
图片马 + 文件包含二次解析 GetShell；
MIME 类型伪造、文件头伪造绕过后端校验。

路径遍历高阶注入（目录穿越）

多层../编码绕过、URL 双重编码、Unicode 编码绕过过滤；
Windows：C:\windows\system32绝对路径、短文件名绕过；
符号链接软链接文件读取注入，绕过文件访问权限。

文件包含高阶注入

PHP 伪协议注入：php://input、php://filter、zip://、phar://、data:// 读取源码、写入木马；
远程文件包含 RFI：远程加载恶意脚本执行；
Phar 反序列化结合文件包含触发任意代码执行。
五、SSRF 高阶攻击方式（内网穿透类注入）

协议滥用注入
file://读取服务器任意本地敏感配置文件；
gopher://构造 TCP 报文攻击内网 Redis、MySQL、FTP、FastCGI；
dict://内网端口扫描、Redis 命令批量执行。


IP 格式绕过白名单
十进制 IP、八进制、十六进制、IPV6、短 IP 地址、域名重定向 302 跳转绕过内网白名单限制。


DNS 重绑定攻击
同一个域名交替解析到外网 + 内网 IP，绕过域名白名单，实现内网横向渗透。


FastCGI 协议攻击（FCGI SSRF）
通过 gopher 协议调用内网 PHP-FPM，直接在服务器任意目录写入 WebShell，无需网站路径可拿权限。


Redis 未授权批量利用
SSRF 打内网 Redis 写入定时任务反弹 Shell、写入 SSH 公钥、写入 Web 木马。

六、权限类高阶注入（业务逻辑攻击，扫描器最难检测）

水平越权 ID 批量遍历注入
用户 ID、订单 ID、流水号、文件编号自增遍历，批量爬取全站用户隐私数据。


垂直越权权限参数篡改注入
Cookie、Session、JWT、请求参数中的角色字段篡改，普通用户提升为管理员权限。


未授权接口路径枚举注入
爆破后台管理路由、隐藏 API 接口，直接访问管理功能。


业务逻辑漏洞注入


验证码复用、前端验证码本地校验绕过；
密码重置越权（用户可控参数篡改他人重置链接）；
支付金额、订单数量数据包篡改；
竞争条件并发漏洞：多次下单、重复提现、优惠券无限领取。

JWT 高阶攻击注入

None 算法绕过、密钥混淆攻击；
Kid、JKU、X5U 参数注入，指向恶意公钥实现任意伪造 Token；
JWT 重放攻击、刷新令牌劫持、会话固定攻击。
七、中间件 & 配置类高级攻击注入
Nginx 解析漏洞注入、路径别名漏洞、静态路径错误配置遍历
Tomcat PUT 方法任意文件上传注入、弱口令后台部署 WAR 木马
Apache 多后缀解析漏洞、目录遍历漏洞
Redis 未授权访问、主从复制 RCE、SSH 密钥注入提权
MongoDB 权限绕过、内置函数注入
FTP 匿名访问、SMB 弱口令哈希抓取、永恒之蓝内网溢出攻击
八、内网横向高阶渗透攻击（红队高级攻击）
哈希传递（PTH）、票据传递（PTT）、黄金票据、白银票据域权限注入
LDAP 注入、Kerberos 协议漏洞、域内 SPN 扫描、域权限提升
WMI、PsExec、SMB 远程命令执行批量横向移动
内存凭证抓取、Mimikatz 抓取 Windows 明文密码
约束委派、非约束委派权限劫持提权
九、云原生高级注入攻击
容器逃逸攻击：挂载宿主机 Docker Socket 逃逸、特权容器逃逸、内核漏洞逃逸
K8s API Server 未授权访问、Dashboard 弱口令注入
ServiceAccount 权限过高泄露 Secret 密钥、镜像恶意后门注入
容器环境变量泄露数据库、Redis 账号密码注入
十、WAF 绕过高阶攻击手段
分段传输注入、HTTP 参数污染 HPP、多参数同名拆分 Payload 绕过
请求头畸形、HTTP 协议模糊化、换行拆分数据包绕过规则匹配
多编码嵌套、字符变异、注释拆分、动态变形 Payload 绕过特征库
CDN 节点、反向代理路由差异、IP 伪装绕过本地 WAF 防护