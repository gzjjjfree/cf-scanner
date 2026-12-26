package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gzjjjfree/cf-scanner/internal/notwork"
	"github.com/schollz/progressbar/v3"
)

// 结构体定义，用于 JSON 和 CSV 导出
type FinalResult struct {
	IP          string    `json:"address"`
	Latency     string    `json:"-"` // 用于展示和 CSV 的字符串
	DownloadMBs float64   `json:"-"` // 下载速度
	RawLatency  int64     `json:"-"` // 内部排序用的数值 (ms)
	isSuccess   bool      `json:"-"`
	CreatedAt   time.Time `json:"-"` // 记录测试时间
}

// Logger 定义了扫描器需要的日志能力
// 只要任何类型实现了这个 WriteLog 方法，就可以传给扫描器
type Logger interface {
	WriteLog(string)
	GetTheme() progressbar.Theme // 获取进度条主题
	GetColorCodes() bool
}

// 定义全局变量
var (
	CancelScan  context.CancelFunc
	Conf        ScanConfig
	Status      ScanStatus
	StatusMutex sync.Mutex
)

type ScanStatus struct {
	IsRunning bool `json:"is_running"`
	WaitStop  bool
}

// 定义发送给前端的消息结构
type WSMessage struct {
	Type string `json:"type"` // "log" 或 "status"
	Data any    `json:"data"` // 日志内容 或 状态对象
}

type ScanConfig struct {
	NThreads     int     `json:"nthreads"`    // 并发协程数
	MinLatency   int64   `json:"min_latency"` // 最小延迟
	FinalCount   int     `json:"final_count"` // 最终结果保留的数
	MinSpeed     float64 `json:"min_speed"`   // 最小下载速度
	TestNum      int     `json:"test_num"`    // 每段 IP 抽样数
	FilePath     string  `json:"file_path"`   // IP 来源文件路径
	SniDomain    string  `json:"sni_domain"`  // 测试的地址
	OutPrefix    string  `json:"out_prefix"`  // 输出文件的前缀
	JsonPath     string  `json:"json_path"`   // 追加文件的路径
	AppendMode   bool    `json:"append_mode"` // 是否启用追加
	ShowVer      bool    `json:"show_ver"`    // 是否显示版本
	ShowWeb      bool    `json:"show_web"`    // 是否启用 web GUI
	ShouldRun    bool    `json:"should_run"`  // 运行扫描
	DownloadV5   bool    // 是否下载 v5-result
	V5Tag        string  // v5-result 下载的 release tag，默认 custom-build，可固定到具体版本
	V5SHA256     string  // 可选：固定 v5-result 可执行文件的期望 SHA256，下载后强制校验
	Wsconnet     string  `json:"wsconnet"`      // WS 路径
	SpeedTimeout int     `json:"speed_timeout"` // 深度测速阶段每个 IP 的超时时间（秒）
	ScanTimeout  int     `json:"scan_timeout"`  // 扫描阶段每个 IP 的超时时间（秒，TCP 拨号 + TLS 握手）
}

// 检查扫描参数，防止不合理设置
func (conf *ScanConfig) Check() {
	if conf.NThreads <= 0 || conf.NThreads > 500 {
		conf.NThreads = 100 // 给予默认值
	}

	if conf.MinLatency <= 10 || conf.MinLatency > 2000 {
		conf.MinLatency = 200 // 给予默认值
	}

	if conf.FinalCount <= 1 || conf.FinalCount > 1000 {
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

	if conf.TestNum <= 1 || conf.TestNum > 5000 {
		conf.TestNum = 500 // 给予默认值
	}

	if conf.FilePath == "" {
		conf.FilePath = "ip.txt" // 给予默认值
	}

	if !IsValidURL(conf.SniDomain) {
		conf.SniDomain = "speed.cloudflare.com/__down?bytes=100000000" // 给予默认值
	}

	// Wsconnet 会被拼接进 wss:// URL，非法路径（可注入 query/fragment/主机）直接清空禁用，
	// 并打印告警避免用户误以为 WS 检测仍在生效
	if conf.Wsconnet != "" && !IsValidWSPath(conf.Wsconnet) {
		fmt.Printf("⚠️ WS 路径非法（仅允许以 / 开头的纯路径，不能包含 ? # @ \\ 空白或控制字符）: %q，已忽略 WS 检测配置\n", conf.Wsconnet)
		conf.Wsconnet = ""
	}

	// OutPrefix/JsonPath 用户可控且直接参与文件写入路径，统一清洗并
	// 限制在当前工作目录内，防止 ../ 或越界绝对路径把结果写到预期目录之外
	conf.OutPrefix = sanitizeOutputPath(conf.OutPrefix, "result/result")
	conf.JsonPath = sanitizeOutputPath(conf.JsonPath, "okresult.json")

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

func IsValidURL(str string) bool {
	u, err := url.Parse(str)
	// 解析出错、协议为空、或主机名为空，都视为非法
	if err != nil || u.Scheme == "" || u.Host == "" {
		u, err = url.Parse("https://" + str)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return false
		}
	}
	return true
}

// IsValidWSPath 校验 WS 路径是否为安全的纯路径：
// 必须以 "/" 开头，且不能包含 "?", "#", "@", "\"、空白或控制字符。
// Wsconnet 会被直接拼接进 "wss://"+host+path 的 URL 中，若缺少此校验：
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

type IPAddr struct {
	Address string `json:"address"`
}

func (c *ScanConfig) CheckWSConnections(domain string, okPath string, resultPath string) error {
	// 1. 设置默认值逻辑
	if okPath == "" {
		okPath = "result/result1.json"
	}
	if resultPath == "" {
		resultPath = "result/result.json"
	}

	// 2. 读取并合并地址
	ipSet := make(map[string]struct{}) // 用于去重

	dir, _ := os.Getwd()
	fmt.Printf("当前工作目录: %s\n", dir)

	paths := []string{okPath, resultPath}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Printf("跳过无法读取的文件: %s\n", path)
			continue
		}

		var entries []IPAddr
		if err := json.Unmarshal(data, &entries); err != nil {
			fmt.Printf("解析文件 %s 失败: %v\n", path, err)
			continue
		}

		for _, entry := range entries {
			if entry.Address != "" {
				ipSet[entry.Address] = struct{}{}
			}
		}
	}

	if len(ipSet) == 0 {
		return fmt.Errorf("没有从指定文件中读取到任何有效地址")
	}

	fmt.Printf("共加载 %d 个唯一 IP，开始检测域名 [%s] 的 WS 可用性...\n", len(ipSet), domain)

	// 3. 执行检测（map 遍历顺序随机，先排序保证输出与黑名单写入顺序稳定）
	ips := make([]string, 0, len(ipSet))
	for ip := range ipSet {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	var invalidIPs []IPAddr
	var validIPs []IPAddr
	for _, ip := range ips {
		if c.checkWSAvailability(ip, domain) {
			fmt.Printf("[√] IP %s 可用\n", ip)
			validIPs = append(validIPs, IPAddr{Address: ip})
		} else {
			fmt.Printf("[X] IP %s 不可用 (403 或连接失败)\n", ip)
			invalidIPs = append(invalidIPs, IPAddr{Address: ip}) // 记录失败者
		}
	}

	// 4. (可选) 将结果保存到新文件，防止下次重复检测
	if len(validIPs) > 0 {
		outputData, err := json.MarshalIndent(validIPs, "", "    ")
		if err != nil {
			fmt.Printf("序列化可用 IP 失败: %v\n", err)
		} else {
			if err := os.WriteFile("ws_verified_results.json", outputData, 0644); err != nil {
				fmt.Printf("保存可用 IP 失败: %v\n", err)
			} else {
				fmt.Printf("检测完成，已将 %d 个可用 IP 保存至 ws_verified_results.json\n", len(validIPs))
			}
		}
	}

	c.SaveNotWork(invalidIPs)

	return nil
}

func (c *ScanConfig) SaveNotWork(invalidIPs []IPAddr) {
	if len(invalidIPs) == 0 {
		return
	}

	addrs := make([]string, 0, len(invalidIPs))
	for _, item := range invalidIPs {
		if addr := strings.TrimSpace(item.Address); addr != "" {
			addrs = append(addrs, addr)
		}
	}
	if len(addrs) == 0 {
		return
	}

	added, pruned, total, err := notwork.Add(notwork.DefaultPath, addrs, time.Now())
	if err != nil {
		fmt.Printf("保存黑名单失败: %v\n", err)
		return
	}
	if added == 0 && pruned == 0 {
		return
	}
	fmt.Printf("已更新 %s: 新增 %d 个失效 IP，清理/淘汰 %d 条（当前 %d 条）\n",
		notwork.DefaultPath, added, pruned, total)
}
