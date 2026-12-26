package scanner

import (
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestIsValidURL 校验协议收紧：显式协议仅允许 http/https；
// 无协议输入自动补 https:// 前缀。host:port 形式与 query 中含 "://"
// 的输入不得被误判为显式协议。
func TestIsValidURL(t *testing.T) {
	valid := []string{
		"example.com",
		"example.com/path",
		"speed.cloudflare.com/__down?bytes=100000000", // 默认 SniDomain 形态
		"1.2.3.4",
		"example.com:8443/path",              // host:port 形式，不是显式协议
		"example.com/redirect?url=https://x", // "://" 出现在 query 中而非开头
		"https://example.com",
		"http://example.com:8080/path",
		"HTTPS://Example.COM", // 协议大小写不敏感
	}
	for _, s := range valid {
		if !IsValidURL(s) {
			t.Errorf("IsValidURL(%q) = false, want true", s)
		}
	}

	invalid := []string{
		"",
		"ftp://example.com",
		"file:///etc/passwd",
		"wss://example.com/ws",
		"//example.com/path", // 协议相对 URL 变形（补前缀后 host 为空）
		"https:///path",      // 空 host
	}
	for _, s := range invalid {
		if IsValidURL(s) {
			t.Errorf("IsValidURL(%q) = true, want false", s)
		}
	}
}

func TestIsValidWSPath(t *testing.T) {
	valid := []string{
		"/ws",
		"/",
		"/v1/ws",
		"/ws;param=1", // 分号不改变 URL 结构，允许
		"/%41ws",      // 合法百分号转义（%41 = 'A'）
		"/ws%20path",  // 合法转义的空格（%20），原始字符检查不拦截编码形式
	}
	for _, s := range valid {
		if !IsValidWSPath(s) {
			t.Errorf("IsValidWSPath(%q) = false, want true", s)
		}
	}

	invalid := []string{
		"",              // 空串
		"ws",            // 缺少前导 /，拼接后可劫持主机（host@evil.com）
		"@evil.com",     // 直接劫持目标主机
		"/ws@evil.com",  // userinfo 注入
		"/ws?x=1",       // query 注入
		"/ws#frag",      // fragment 注入
		"/ws ",          // 尾部空白
		"/ws\t",         // 制表符
		"/ws\n",         // 换行（CRLF 注入）
		"/ws\r",         // 回车
		"/ws\x00",       // NUL 控制字符
		"/ws\\x",        // 反斜杠
		"//evil.com/ws", // 协议相对 URL 变形
		"/路径/测试",        // 非 ASCII：RFC 3986 路径应为 ASCII，原样进请求行有歧义
		"/wsé",          // 非 ASCII 字符
		// 回归保护：非法百分号转义能通过字符检查，但 url.Parse 必然失败——
		// 若不在入口拒绝，批量检测会把它误判为"网络失败"，全部地址被写入黑名单
		"/%zz",  // 非十六进制转义
		"/ws%",  // 尾部孤立 %
		"/ws%2", // 截断的转义（缺少第二个十六进制数字）
		"/%g1",  // 非十六进制字符
		"/%2",   // 截断的转义
	}
	for _, s := range invalid {
		if IsValidWSPath(s) {
			t.Errorf("IsValidWSPath(%q) = true, want false", s)
		}
	}
}

func TestCheckClearsInvalidWsConnect(t *testing.T) {
	// 非法路径应被清空并禁用 WS 检测
	conf := ScanConfig{WsConnect: "/ws?inject=1"}
	conf.Check()
	if conf.WsConnect != "" {
		t.Errorf("Check() 后 WsConnect = %q, want 空串", conf.WsConnect)
	}

	// 合法路径应保留
	conf = ScanConfig{WsConnect: "/ws"}
	conf.Check()
	if conf.WsConnect != "/ws" {
		t.Errorf("Check() 后 WsConnect = %q, want %q", conf.WsConnect, "/ws")
	}

	// 空值不受影响
	conf = ScanConfig{}
	conf.Check()
	if conf.WsConnect != "" {
		t.Errorf("Check() 后 WsConnect = %q, want 空串", conf.WsConnect)
	}
}

func TestSanitizeOutputPath(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd() 失败: %v", err)
	}

	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"空串回退默认", "", "result/result"},
		{"点号回退默认", ".", "result/result"},
		{"正常相对路径保留", "result/result", "result/result"},
		{"清洗冗余成分", "./result//./result", "result/result"},
		{"去除首尾空白", "  result/result  ", "result/result"},
		{"相对路径 .. 越界回退", "../evil.json", "result/result"},
		{"嵌套 .. 越界回退", "result/../../evil.json", "result/result"},
		{"工作目录外绝对路径回退", filepath.Join(t.TempDir(), "evil.json"), "result/result"},
		{"工作目录内绝对路径保留", filepath.Join(wd, "okresult.json"), filepath.Join(wd, "okresult.json")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := sanitizeOutputPath(tc.input, "result/result")
			if got != tc.want {
				t.Errorf("sanitizeOutputPath(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

// 回归保护：词法路径检查无法阻止"工作目录内的路径组件是指向外部目录的
// 符号链接"——若 result/ 是指向 /etc 的符号链接，输出文件仍会写到工作目录
// 之外。sanitizeOutputPath 必须解析符号链接后复查包含关系，越界回退默认值。
func TestSanitizeOutputPathRejectsSymlinkEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 创建符号链接需要特权，跳过")
	}
	wd := t.TempDir()
	outside := t.TempDir()

	// 指向工作目录之外的符号链接目录
	if err := os.Symlink(outside, filepath.Join(wd, "evil-dir")); err != nil {
		t.Skipf("无法创建符号链接: %v", err)
	}
	// 指向工作目录之外文件的符号链接
	target := filepath.Join(outside, "f.json")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatalf("写入符号链接目标文件失败: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(wd, "evil-file.json")); err != nil {
		t.Skipf("无法创建符号链接: %v", err)
	}

	cases := []struct {
		name  string
		input string
	}{
		{"符号链接目录下的待创建文件", "evil-dir/x.json"},
		{"符号链接指向的已存在文件", "evil-file.json"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, warn := sanitizeOutputPathIn(tc.input, "result/result", wd)
			if got != "result/result" {
				t.Errorf("sanitizeOutputPathIn(%q) = %q, want 回退默认值 result/result", tc.input, got)
			}
			if warn == "" {
				t.Errorf("sanitizeOutputPathIn(%q) 应返回越界告警", tc.input)
			}
		})
	}

	// 工作目录内的合法路径不得误伤（符号链接防御不改变正常行为）
	if got, _ := sanitizeOutputPathIn("result/result", "result/result", wd); got != "result/result" {
		t.Errorf("合法路径应保留, got %q", got)
	}
	if err := os.MkdirAll(filepath.Join(wd, "sub"), 0o755); err != nil {
		t.Fatalf("创建子目录失败: %v", err)
	}
	if got, _ := sanitizeOutputPathIn("sub/x.json", "result/result", wd); got != "sub/x.json" {
		t.Errorf("真实子目录下的路径应保留, got %q", got)
	}
}

// L5 回归保护：Check() 钳制无效值时必须返回告警（含原值与生效的默认值），
// 避免用户刻意调小的值（如 -l 5 想测严格延迟）被静默重置为默认值而
// 误以为设置已生效；合法值则不得产生任何告警噪音。
// 告警以列表返回（scanner 包不直接写 os.Stderr），由 CLI 层统一输出。
func TestCheckWarnsOnClampedValues(t *testing.T) {
	// 用户刻意调小的 MaxLatency 被重置：必须返回告警且包含原值与默认值
	conf := ScanConfig{MaxLatency: 5}
	warnings := conf.Check()
	joined := strings.Join(warnings, "")
	if !strings.Contains(joined, "⚠️") {
		t.Errorf("钳制时应返回告警，实际: %q", joined)
	}
	if !strings.Contains(joined, "5") || !strings.Contains(joined, "200") {
		t.Errorf("告警应包含原值与生效默认值，实际: %q", joined)
	}
	if conf.MaxLatency != 200 {
		t.Errorf("MaxLatency = %d, want 200", conf.MaxLatency)
	}

	// 全部合法值：不得产生告警噪音
	conf = ScanConfig{
		NThreads: 100, MaxLatency: 200, FinalCount: 10, MinSpeed: 5,
		SpeedTimeout: 5, ScanTimeout: 2, TestNum: 500,
		SniDomain: "example.com", FilePath: "ip.txt",
		OutPrefix: "result/result", JsonPath: "okresult.json",
	}
	if warnings := conf.Check(); len(warnings) != 0 {
		t.Errorf("合法配置不应返回告警，实际: %q", warnings)
	}
}

// 回归保护：NaN 对任何数值比较均为 false（NaN <= 0.1 与 NaN > 30 皆假），
// 大小比较无法捕获它；而测速筛选 speed < NaN 同样恒为 false，任何测速成功
// 的 IP 都会通过阈值（--speed NaN 绕过速度门槛）。Check() 必须显式拒绝
// NaN 并钳制为默认值 5。
func TestCheckRejectsNaNMinSpeed(t *testing.T) {
	conf := ScanConfig{MinSpeed: math.NaN()}
	warnings := conf.Check()
	if conf.MinSpeed != 5 {
		t.Errorf("MinSpeed = %v, want 5（NaN 应钳制为默认值）", conf.MinSpeed)
	}
	if !strings.Contains(strings.Join(warnings, ""), "最低下载速度") {
		t.Errorf("NaN 应触发告警，实际: %q", warnings)
	}
}

// 回归保护：SniDomain 显式指定非 443 端口时，Check() 必须返回告警提示端口
// 将被忽略（扫描与测速强制连接 443），避免用户误以为端口设置已生效；
// 无端口或显式 443 端口不得产生告警噪音。
func TestCheckWarnsOnNon443Port(t *testing.T) {
	base := ScanConfig{
		NThreads: 100, MaxLatency: 200, FinalCount: 10, MinSpeed: 5,
		SpeedTimeout: 5, ScanTimeout: 2, TestNum: 500, FilePath: "ip.txt",
		OutPrefix: "result/result", JsonPath: "okresult.json",
	}

	// 非 443 端口：必须告警且包含端口号
	conf := base
	conf.SniDomain = "example.com:8443/x"
	joined := strings.Join(conf.Check(), "")
	if !strings.Contains(joined, "8443") || !strings.Contains(joined, "443") {
		t.Errorf("非 443 端口应告警并包含端口号，实际: %q", joined)
	}

	// 显式 443 端口：与强制行为一致，不得告警
	conf = base
	conf.SniDomain = "example.com:443/x"
	if warnings := conf.Check(); len(warnings) != 0 {
		t.Errorf("显式 443 端口不应告警，实际: %q", warnings)
	}

	// 无端口：不得告警
	conf = base
	conf.SniDomain = "example.com/x"
	if warnings := conf.Check(); len(warnings) != 0 {
		t.Errorf("无端口不应告警，实际: %q", warnings)
	}
}

func TestCheckSanitizesOutputPaths(t *testing.T) {
	// 越界路径应回退默认值
	conf := ScanConfig{OutPrefix: "../../etc/cron.d/evil", JsonPath: "/tmp/evil.json"}
	conf.Check()
	if conf.OutPrefix != "result/result" {
		t.Errorf("Check() 后 OutPrefix = %q, want %q", conf.OutPrefix, "result/result")
	}
	if conf.JsonPath != "okresult.json" {
		t.Errorf("Check() 后 JsonPath = %q, want %q", conf.JsonPath, "okresult.json")
	}

	// 合法路径应保留（仅清洗）
	conf = ScanConfig{OutPrefix: "./result/result", JsonPath: "./okresult.json"}
	conf.Check()
	if conf.OutPrefix != "result/result" {
		t.Errorf("Check() 后 OutPrefix = %q, want %q", conf.OutPrefix, "result/result")
	}
	if conf.JsonPath != "okresult.json" {
		t.Errorf("Check() 后 JsonPath = %q, want %q", conf.JsonPath, "okresult.json")
	}

	// 空值回退默认
	conf = ScanConfig{}
	conf.Check()
	if conf.OutPrefix != "result/result" || conf.JsonPath != "okresult.json" {
		t.Errorf("Check() 后默认路径 = %q / %q, want result/result / okresult.json", conf.OutPrefix, conf.JsonPath)
	}
}

// 回归保护：FilePath/IPv6FilePath 与 OutPrefix/JsonPath 采用同一路径清洗
// 策略——文件不存在时会自动下载写入该路径，越界路径（如 --ipv6-file
// /etc/foo）必须回退默认值，不得把下载写入工作目录之外。
func TestCheckSanitizesFilePaths(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd() 失败: %v", err)
	}

	// 越界 FilePath 回退默认 ip.txt
	conf := ScanConfig{FilePath: "../evil.txt"}
	conf.Check()
	if conf.FilePath != "ip.txt" {
		t.Errorf("Check() 后 FilePath = %q, want %q", conf.FilePath, "ip.txt")
	}

	// 工作目录外绝对路径的 IPv6FilePath 回退默认（不写入 /etc 等外部路径）
	conf = ScanConfig{IPv6FilePath: filepath.Join(t.TempDir(), "evil.txt")}
	conf.Check()
	if conf.IPv6FilePath != "ips-v6.txt" {
		t.Errorf("Check() 后 IPv6FilePath = %q, want %q", conf.IPv6FilePath, "ips-v6.txt")
	}

	// 空 IPv6FilePath 保持"功能关闭"语义：不回退、不清洗
	conf = ScanConfig{}
	conf.Check()
	if conf.IPv6FilePath != "" {
		t.Errorf("Check() 后 IPv6FilePath = %q, want 空串（功能关闭）", conf.IPv6FilePath)
	}
	if conf.FilePath != "ip.txt" {
		t.Errorf("Check() 后 FilePath = %q, want %q", conf.FilePath, "ip.txt")
	}

	// 合法路径应保留（仅清洗冗余成分）
	conf = ScanConfig{FilePath: "./ip.txt", IPv6FilePath: "./lists/ips-v6.txt"}
	conf.Check()
	if conf.FilePath != "ip.txt" {
		t.Errorf("Check() 后 FilePath = %q, want %q", conf.FilePath, "ip.txt")
	}
	if conf.IPv6FilePath != "lists/ips-v6.txt" {
		t.Errorf("Check() 后 IPv6FilePath = %q, want %q", conf.IPv6FilePath, "lists/ips-v6.txt")
	}

	// 工作目录内绝对路径保留
	inWD := filepath.Join(wd, "ip.txt")
	conf = ScanConfig{FilePath: inWD}
	conf.Check()
	if conf.FilePath != inWD {
		t.Errorf("Check() 后 FilePath = %q, want %q", conf.FilePath, inWD)
	}
}
