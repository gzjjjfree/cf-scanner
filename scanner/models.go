package scanner

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// 输出文件默认路径（相对当前工作目录）。
// 单一来源：cmd 的 flag 默认值、Check() 的清洗回退、CheckWSConnections
// 的内部回退均引用这里，避免多处硬编码漂移。
const (
	// DefaultOutPrefix 是扫描输出文件（CSV/JSON）的默认路径前缀。
	DefaultOutPrefix = "result/result"

	// DefaultJsonPath 是 okresult 类追加输出文件的默认路径。
	DefaultJsonPath = "okresult.json"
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
	ScanTimeout    int     // 扫描阶段每个 IP 的超时时间（秒，TCP 拨号 + TLS 握手）
	BlacklistPath  string  // 黑名单文件路径（--blacklist-path）：非空时启用黑名单（读取过滤 + 失败写入），空（默认）时功能关闭
}

// 检查扫描参数，防止不合理设置
func (conf *ScanConfig) Check() {
	if conf.NThreads <= 0 || conf.NThreads > 500 {
		conf.NThreads = 100 // 给予默认值
	}

	if conf.MaxLatency <= 10 || conf.MaxLatency > 2000 {
		conf.MaxLatency = 200 // 给予默认值
	}

	// 1 是合法值（只要最佳 1 个结果/每段抽 1 个），仅 <1 或超上限才钳制
	if conf.FinalCount < 1 || conf.FinalCount > 1000 {
		conf.FinalCount = 10 // 给予默认值
	}

	if conf.MinSpeed <= 0.1 || conf.MinSpeed > 30 {
		conf.MinSpeed = 5 // 给予默认值
	}

	if conf.SpeedTimeout <= 0 || conf.SpeedTimeout > 60 {
		conf.SpeedTimeout = 5 // 给予默认值（秒）
	}

	if conf.ScanTimeout <= 0 || conf.ScanTimeout > 60 {
		conf.ScanTimeout = 2 // 给予默认值（秒）
	}

	// 1 是合法值（每段只抽 1 个 IP），仅 <1 或超上限才钳制
	if conf.TestNum < 1 || conf.TestNum > 5000 {
		conf.TestNum = 500 // 给予默认值
	}

	if conf.FilePath == "" {
		conf.FilePath = "ip.txt" // 给予默认值
	}

	// 黑名单路径为用户输入：清洗首尾空白；空串表示黑名单功能关闭（默认语义）
	conf.BlacklistPath = strings.TrimSpace(conf.BlacklistPath)

	if !IsValidURL(conf.SniDomain) {
		conf.SniDomain = "speed.cloudflare.com/__down?bytes=100000000" // 给予默认值
	}

	// WsConnect 会被拼接进 wss:// URL，非法路径（可注入 query/fragment/主机）直接清空禁用，
	// 并打印告警避免用户误以为 WS 检测仍在生效
	if conf.WsConnect != "" && !IsValidWSPath(conf.WsConnect) {
		fmt.Printf("⚠️ WS 路径非法（仅允许以 / 开头的纯路径，不能包含 ? # @ \\ 空白或控制字符）: %q，已忽略 WS 检测配置\n", conf.WsConnect)
		conf.WsConnect = ""
	}

	// OutPrefix/JsonPath 用户可控且直接参与文件写入路径，统一清洗并
	// 限制在当前工作目录内，防止 ../ 或越界绝对路径把结果写到预期目录之外
	conf.OutPrefix = sanitizeOutputPath(conf.OutPrefix, DefaultOutPrefix)
	conf.JsonPath = sanitizeOutputPath(conf.JsonPath, DefaultJsonPath)

	if conf.V5Tag == "" {
		conf.V5Tag = "custom-build" // 默认下载浮动 tag，可用 --v5-tag 固定版本
	}
}

// sanitizeOutputPath 清洗输出路径并限制其落在当前工作目录内。
// OutPrefix/JsonPath 来自用户输入（CLI 参数或前端传参），直接参与文件写入：
//   - filepath.Clean 消除 "."、多余分隔符等冗余成分；
//   - 空路径、"."、根目录等无意义路径回退到默认值；
//   - 相对路径经 ../ 越界、或绝对路径在工作目录之外时，同样回退到默认值，
//     避免把扫描结果写到预期目录之外（本地 CLI 自伤场景，风险低但需防御）。
//
// 与 Check() 的容错风格一致：非法时打印告警并回退默认值，而不是报错退出。
func sanitizeOutputPath(p, defaultPath string) string {
	cleaned := filepath.Clean(strings.TrimSpace(p))
	if cleaned == "" || cleaned == "." || cleaned == string(filepath.Separator) {
		fmt.Printf("⚠️ 输出路径无效: %q，已使用默认值 %s\n", p, defaultPath)
		return defaultPath
	}

	wd, err := os.Getwd()
	if err != nil {
		// 拿不到工作目录时无法做越界校验，至少保证路径已清洗
		return cleaned
	}

	abs := cleaned
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(wd, cleaned)
	}
	rel, err := filepath.Rel(wd, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		fmt.Printf("⚠️ 输出路径越界（仅允许写入工作目录 %s 内）: %q，已使用默认值 %s\n", wd, p, defaultPath)
		return defaultPath
	}
	return cleaned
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
// 必须以 "/" 开头，且不能包含 "?", "#", "@", "\"、空白或控制字符。
// WsConnect 会被直接拼接进 "wss://"+host+path 的 URL 中，若缺少此校验：
//   - 不以 "/" 开头且含 "@"（如 "@evil.com"）会把 URL 解析成 host@evil.com，劫持目标主机；
//   - "?" / "#" 可注入 query/fragment，改变请求语义；
//   - 空白/控制字符可破坏 URL 结构。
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
	}
	return true
}
