package scanner

import (
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// 文件默认路径（相对当前工作目录）。
// 单一来源：cmd 的 flag 默认值、Check() 的清洗回退、CheckWSConnections
// 的内部回退均引用这里，避免多处硬编码漂移。
const (
	// DefaultOutPrefix 是扫描输出文件（CSV/JSON）的默认路径前缀。
	DefaultOutPrefix = "result/result"

	// DefaultJsonPath 是 okresult 类追加输出文件的默认路径。
	DefaultJsonPath = "okresult.json"

	// DefaultFilePath 是 IP 列表文件（--file/-f）的默认路径。
	// 单一来源：cmd 的 flag 默认值与 Check() 的清洗回退均引用这里。
	DefaultFilePath = "ip.txt"

	// DefaultIPv6FilePath 是 IPv6 列表文件（--ipv6-file）路径无效/越界时的
	// 回退默认路径。该 flag 默认为空串（功能关闭），仅在用户显式指定但
	// 路径非法/越界时回退到这里，避免把自动下载写入工作目录之外。
	DefaultIPv6FilePath = "ips-v6.txt"

	// DefaultSniDomain 是测试地址（SNI 域名/测速下载链接）的默认值。
	// 单一来源：cmd 的 flag 默认值与 Check() 的清洗回退均引用这里。
	DefaultSniDomain = "speed.cloudflare.com/__down?bytes=100000000"
)

// 扫描配置（ScanConfig）不是全局变量：CLI 在启动阶段构建配置
// （cobra flag 绑定 → Check() 钳制）后按值传入各执行函数，
// 运行期只读，无需任何锁机制。
//
// Esc 停止标志也不再用包级全局变量：由调用方创建 Stopper（见 stopper.go），
// 键盘监听协程 Stop() 置位、主流程 Take() 读取并复位，生命周期随扫描分支。

// ScanConfig 由 cobra flag 绑定、Check() 钳制后按值传入各执行函数，
// 运行期只读、从不序列化，因此不带任何 json tag（避免误导读者以为配置会被序列化）。
type ScanConfig struct {
	NThreads       int     // 并发协程数
	MaxLatency     int64   // 最大允许延迟（ms）
	FinalCount     int     // 最终结果保留的数
	MinSpeed       float64 // 最小下载速度
	TestNum        int     // 每段 IP 抽样数
	FilePath       string  // IP 来源文件路径
	IPv6FilePath   string  // IPv6 地址列表文件路径（--ipv6-file，可选，与 FilePath 合并扫描）
	SniDomain      string  // 测试的地址
	OutPrefix      string  // 输出文件的前缀
	JsonPath       string  // 追加文件的路径
	AppendMode     bool    // 是否启用追加
	ShowVer        bool    // 是否显示版本
	ShouldRun      bool    // 运行扫描
	DownloadV5     bool    // 是否下载 v5-result
	V5Tag          string  // v5-result 下载的 release tag，默认 custom-build，可固定到具体版本
	V5SHA256       string  // 可选：固定 v5-result 可执行文件的期望 SHA256，下载后强制校验
	IPListSHA256   string  // 可选：固定自动下载 Cloudflare IP 列表的期望 SHA256，下载后强制校验
	IPv6ListSHA256 string  // 可选：固定自动下载 Cloudflare IPv6 列表的期望 SHA256，下载后强制校验
	WsConnect      string  // WS 路径
	SpeedTimeout   int     // 深度测速阶段每个 IP 的超时时间（秒）
	ScanTimeout    int     // 扫描阶段每个 IP 的超时时间（秒；TCP 拨号与 TLS 握手各自独立计时，单 IP 最坏耗时约为该值的 2 倍）
	BlacklistPath  string  // 黑名单文件路径（--blacklist-path）：非空时启用黑名单（读取过滤 + 失败写入），空（默认）时功能关闭
}

// 检查扫描参数，防止不合理设置。
// 所有钳制分支都会返回告警（含原值与生效的默认值）：用户刻意调小的值
// （如 -l 5 想测严格延迟）被静默重置为默认值时毫无提示，会误以为
// 设置已生效。与 WsConnect/输出路径的告警风格一致。
//
// 告警以列表形式返回（每条以 \n 结尾），由调用方决定输出方式：
// scanner 包不直接写 os.Stderr（与项目其他组件经 Logger/调用方注入输出的
// 分层设计一致），嵌入式调用方可捕获/重定向/忽略这些提示；CLI 层（cmd）
// 经 printErr 统一写 stderr（stdout 承载正常输出，stderr 承载错误，
// `2>err.log` 可捕获配置被钳制的提示）。
func (conf *ScanConfig) Check() []string {
	var warnings []string
	// addWarn 仅收集非空告警（sanitizeOutputPath 无告警时返回空串）
	addWarn := func(w string) {
		if w != "" {
			warnings = append(warnings, w)
		}
	}

	if conf.NThreads <= 0 || conf.NThreads > 500 {
		addWarn(fmt.Sprintf("⚠️ 并发协程数 %d 无效（有效范围 1-500），已使用默认值 100\n", conf.NThreads))
		conf.NThreads = 100 // 给予默认值
	}

	if conf.MaxLatency <= 10 || conf.MaxLatency > 2000 {
		addWarn(fmt.Sprintf("⚠️ 最大延迟 %dms 无效（有效范围 11-2000ms），已使用默认值 200ms\n", conf.MaxLatency))
		conf.MaxLatency = 200 // 给予默认值
	}

	// 1 是合法值（只要最佳 1 个结果/每段抽 1 个），仅 <1 或超上限才钳制
	if conf.FinalCount < 1 || conf.FinalCount > 1000 {
		addWarn(fmt.Sprintf("⚠️ 保留结果数量 %d 无效（有效范围 1-1000），已使用默认值 10\n", conf.FinalCount))
		conf.FinalCount = 10 // 给予默认值
	}

	// NaN 对任何数值比较均为 false（NaN <= 0.1 与 NaN > 30 皆假），大小比较
	// 无法捕获它；而测速筛选 speed < NaN 同样恒为 false，任何测速成功的 IP
	// 都会通过阈值（过滤静默失效，结果混入慢节点）。必须显式拒绝并钳制。
	// （+Inf/-Inf 分别被 >30 / <=0.1 捕获，无需单独处理。）
	if math.IsNaN(conf.MinSpeed) || conf.MinSpeed <= 0.1 || conf.MinSpeed > 30 {
		addWarn(fmt.Sprintf("⚠️ 最低下载速度 %v MB/s 无效（有效范围 >0.1 且 ≤30），已使用默认值 5\n", conf.MinSpeed))
		conf.MinSpeed = 5 // 给予默认值
	}

	if conf.SpeedTimeout <= 0 || conf.SpeedTimeout > 60 {
		addWarn(fmt.Sprintf("⚠️ 测速超时 %ds 无效（有效范围 1-60 秒），已使用默认值 5 秒\n", conf.SpeedTimeout))
		conf.SpeedTimeout = 5 // 给予默认值（秒）
	}

	if conf.ScanTimeout <= 0 || conf.ScanTimeout > 60 {
		addWarn(fmt.Sprintf("⚠️ 扫描超时 %ds 无效（有效范围 1-60 秒），已使用默认值 2 秒\n", conf.ScanTimeout))
		conf.ScanTimeout = 2 // 给予默认值（秒）
	}

	// 1 是合法值（每段只抽 1 个 IP），仅 <1 或超上限才钳制
	if conf.TestNum < 1 || conf.TestNum > 5000 {
		addWarn(fmt.Sprintf("⚠️ 抽样数 %d 无效（有效范围 1-5000），已使用默认值 500\n", conf.TestNum))
		conf.TestNum = 500 // 给予默认值
	}

	if conf.FilePath == "" {
		conf.FilePath = DefaultFilePath // 给予默认值
	}

	// 黑名单路径为用户输入：清洗首尾空白；空串表示黑名单功能关闭（默认语义）
	conf.BlacklistPath = strings.TrimSpace(conf.BlacklistPath)

	if !IsValidURL(conf.SniDomain) {
		addWarn(fmt.Sprintf("⚠️ 测试地址 %q 无效，已使用默认值 %s\n", conf.SniDomain, DefaultSniDomain))
		conf.SniDomain = DefaultSniDomain // 给予默认值
	} else if host, err := extractHost(conf.SniDomain); err == nil && net.ParseIP(host) != nil {
		// SNI 为纯 IP 时 CF 边缘节点不会为 IP 签发匹配证书，所有 TLS 握手
		// 必然失败，最终被误报为"没有 IP 通过测试/移动网络封锁"等误导性诊断。
		// 提前告警指明真正原因（仅告警不钳制：用户可能有意测试 IP 直连场景）。
		addWarn(fmt.Sprintf("⚠️ 测试地址主机 %q 是纯 IP：SNI 应为域名而非 IP，证书校验将失败，扫描可能全部握手失败\n", host))
	} else if port := sniPort(conf.SniDomain); port != "" && port != "443" {
		// 扫描与测速强制连接 443 端口（见 parseHostURL/testSpeed），用户显式
		// 指定的其他端口会被静默丢弃；此处告警避免用户误以为端口设置已生效。
		addWarn(fmt.Sprintf("⚠️ 测试地址中的端口 %s 将被忽略：扫描与测速强制连接 443 端口\n", port))
	}

	// WsConnect 会被拼接进 wss:// URL，非法路径（可注入 query/fragment/主机）直接清空禁用，
	// 并返回告警避免用户误以为 WS 检测仍在生效
	if conf.WsConnect != "" && !IsValidWSPath(conf.WsConnect) {
		addWarn(fmt.Sprintf("⚠️ WS 路径非法（仅允许以 / 开头的纯 ASCII 路径，百分号转义须为合法 %%XX，不能包含 ? # @ \\ 空白、控制字符或非 ASCII 字符）: %q，已忽略 WS 检测配置\n", conf.WsConnect))
		conf.WsConnect = ""
	}

	// OutPrefix/JsonPath/FilePath/IPv6FilePath 均用户可控且直接参与文件写入
	// 路径（输出文件写入；IP 列表文件不存在时还会自动下载写入该路径），
	// 统一清洗并限制在当前工作目录内，防止 ../ 或越界绝对路径把文件
	// 写到预期目录之外（如 --ipv6-file /etc/foo 触发下载写入 /etc/foo）。
	// FilePath 为空已在上方回填默认值；IPv6FilePath 为空表示功能关闭
	// （默认语义），不清洗不回退，仅在用户显式指定时校验。
	var warn string
	conf.OutPrefix, warn = sanitizeOutputPath(conf.OutPrefix, DefaultOutPrefix)
	addWarn(warn)
	conf.JsonPath, warn = sanitizeOutputPath(conf.JsonPath, DefaultJsonPath)
	addWarn(warn)
	conf.FilePath, warn = sanitizeOutputPath(conf.FilePath, DefaultFilePath)
	addWarn(warn)
	if conf.IPv6FilePath != "" {
		conf.IPv6FilePath, warn = sanitizeOutputPath(conf.IPv6FilePath, DefaultIPv6FilePath)
		addWarn(warn)
	}

	if conf.V5Tag == "" {
		conf.V5Tag = "custom-build" // 默认下载浮动 tag，可用 --v5-tag 固定版本
	}

	return warnings
}

// sanitizeOutputPath 清洗文件路径并限制其落在当前工作目录内。
// OutPrefix/JsonPath/FilePath/IPv6FilePath 均来自用户输入（CLI 参数），
// 直接参与文件写入（输出文件写入；IP 列表文件不存在时自动下载写入）：
//   - filepath.Clean 消除 "."、多余分隔符等冗余成分；
//   - 空路径、"."、根目录等无意义路径回退到默认值；
//   - 相对路径经 ../ 越界、或绝对路径在工作目录之外时，同样回退到默认值，
//     避免把文件写到预期目录之外（本地 CLI 自伤场景，风险低但需防御）；
//   - 工作目录内的符号链接指向外部目录时，解析符号链接后复查包含关系，
//     越界同样回退到默认值（词法检查无法防御此类绕过）。
//
// 与 Check() 的容错风格一致：非法时返回告警并回退默认值，而不是报错退出。
// 返回 (清洗后的路径, 告警消息)：告警为空串表示无问题，由调用方（Check →
// CLI 层）决定输出方式，本函数不直接写 os.Stderr。
func sanitizeOutputPath(p, defaultPath string) (string, string) {
	wd, err := os.Getwd()
	if err != nil {
		// 拿不到工作目录时无法做越界校验，至少保证路径已清洗
		return filepath.Clean(strings.TrimSpace(p)), ""
	}
	return sanitizeOutputPathIn(p, defaultPath, wd)
}

// sanitizeOutputPathIn 是 sanitizeOutputPath 的可测试实现：wd 为工作目录
// 边界（由调用方传入，测试可注入临时目录，不依赖进程当前目录）。
func sanitizeOutputPathIn(p, defaultPath, wd string) (string, string) {
	cleaned := filepath.Clean(strings.TrimSpace(p))
	if cleaned == "" || cleaned == "." || cleaned == string(filepath.Separator) {
		return defaultPath, fmt.Sprintf("⚠️ 路径无效: %q，已使用默认值 %s\n", p, defaultPath)
	}

	abs := cleaned
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(wd, cleaned)
	}
	rel, err := filepath.Rel(wd, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return defaultPath, fmt.Sprintf("⚠️ 路径越界（仅允许在工作目录 %s 内）: %q，已使用默认值 %s\n", wd, p, defaultPath)
	}

	// 符号链接绕过防御：词法检查无法阻止"工作目录内的路径组件是指向外部
	// 目录的符号链接"（如 result/ 是指向 /etc 的符号链接，输出文件仍会写到
	// 工作目录之外）。解析已存在的路径组件后复查包含关系；目标文件尚不存在
	// （待创建）时解析其最深的已存在祖先目录。
	//
	// 注意：这是启动时的静态检查，检查与写入之间仍有 TOCTOU 窗口（目录可能
	// 在事后被替换为符号链接）。彻底防御需基于目录句柄的 openat 安全创建
	// （O_NOFOLLOW 逐组件下钻），涉及全部写入路径的改造，对本地 CLI 自伤
	// 场景不成比例，此处不展开。
	if resolved, rerr := resolveExistingSymlinks(abs); rerr == nil {
		if rel2, rerr2 := filepath.Rel(wd, resolved); rerr2 != nil || rel2 == ".." || strings.HasPrefix(rel2, ".."+string(filepath.Separator)) {
			return defaultPath, fmt.Sprintf("⚠️ 路径经符号链接指向工作目录之外（仅允许在工作目录 %s 内）: %q，已使用默认值 %s\n", wd, p, defaultPath)
		}
	}
	return cleaned, ""
}

// resolveExistingSymlinks 解析 abs 中已存在路径组件的符号链接。
// abs 本身存在时直接返回完全解析后的路径；abs 不存在（待创建的输出文件/
// 目录）时解析其最深的已存在祖先目录，再拼接剩余未解析组件。
// 无法解析出任何已存在祖先（如权限问题）时返回错误。
func resolveExistingSymlinks(abs string) (string, error) {
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	}
	dir := filepath.Dir(abs)
	for {
		resolvedDir, err := filepath.EvalSymlinks(dir)
		if err == nil {
			rest, rerr := filepath.Rel(dir, abs)
			if rerr != nil {
				return "", rerr
			}
			return filepath.Join(resolvedDir, rest), nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", err
		}
		dir = parent
	}
}

// IsValidURL 校验目标地址是否为可用的 http/https URL，接受两种形态：
//   - 显式带协议前缀：仅允许 http/https，其他协议（ftp://、file://、wss:// 等）判为非法；
//   - 不带协议（裸域名/路径，如 "example.com/path"）：自动补 https:// 前缀后校验。
//
// 注意 "host:port/path"（如 "example.com:8443/x"）不是显式协议——url.Parse 会把
// "example.com" 解析成 scheme，但它实际是主机端口形式；因此仅当 "://" 之前的
// 部分是合法 scheme token 时才按显式协议处理，避免误杀 host:port 输入。
func IsValidURL(str string) bool {
	if idx := strings.Index(str, "://"); idx > 0 && isSchemeToken(str[:idx]) {
		if !strings.EqualFold(str[:idx], "http") && !strings.EqualFold(str[:idx], "https") {
			return false
		}
		u, err := url.Parse(str)
		return err == nil && u.Host != ""
	}
	u, err := url.Parse("https://" + str)
	return err == nil && u.Host != ""
}

// isSchemeToken 判断 s 是否为合法的 URL 协议 token
// （RFC 3986：以字母开头，后接字母/数字/+/-/.）。
func isSchemeToken(s string) bool {
	if s == "" || !isASCIILetter(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if isASCIILetter(c) || isASCIIDigit(c) || c == '+' || c == '-' || c == '.' {
			continue
		}
		return false
	}
	return true
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

// IsValidWSPath 校验 WS 路径是否为安全的纯路径：
// 必须以 "/" 开头，且不能包含 "?", "#", "@", "\"、空白、控制字符或非 ASCII 字符；
// 百分号转义必须为合法的 %XX 形式（两个十六进制数字）。
// WsConnect 会被直接拼接进 "wss://"+host+path 的 URL 中，若缺少此校验：
//   - 不以 "/" 开头且含 "@"（如 "@evil.com"）会把 URL 解析成 host@evil.com，劫持目标主机；
//   - "?" / "#" 可注入 query/fragment，改变请求语义；
//   - 空白/控制字符可破坏 URL 结构；
//   - 非 ASCII 字符按 RFC 3986 不属于 URI 路径的合法字符（应百分号编码），
//     原样进入 HTTP 请求行可能被服务端/Go http 层拒绝或产生歧义；
//   - 非法百分号转义（如 "/%zz"）能通过字符检查，但后续 url.Parse/HTTP 请求
//     必然失败——批量检测中会被误判为"网络失败"，最终把全部地址写入黑名单。
func IsValidWSPath(s string) bool {
	// 拒绝空串、缺少前导 "/"、以及 "//" 开头的协议相对路径变形
	if s == "" || s[0] != '/' || strings.HasPrefix(s, "//") {
		return false
	}
	for _, r := range s {
		if r == '?' || r == '#' || r == '@' || r == '\\' || r == ' ' {
			return false
		}
		if r < 0x20 || r == 0x7f {
			return false
		}
		// RFC 3986：URI 路径应为 ASCII，非 ASCII 字符一律拒绝
		if r >= 0x80 {
			return false
		}
	}
	// 百分号转义校验：% 后必须紧跟两个十六进制数字（RFC 3986 pct-encoding）。
	// 非法转义（"/%zz"、尾部孤立 "%"、截断的 "%2"）会让 url.Parse 报错，
	// 必须在入口拒绝，而不是留给拨号阶段产生晦涩的"连接失败"。
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+2 >= len(s) || !isHexDigit(s[i+1]) || !isHexDigit(s[i+2]) {
			return false
		}
	}
	// 完整 URL 解析校验：确认拼接后的 wss URL 可被解析且路径未被改写
	// （与检测阶段的实际解析行为一致，兜底字符检查之外的 URL 级问题）。
	u, err := url.Parse("wss://example.com" + s)
	return err == nil && u.EscapedPath() == s
}

// isHexDigit 判断 c 是否为十六进制数字（0-9/a-f/A-F）。
func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
