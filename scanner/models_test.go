package scanner

import (
	"os"
	"path/filepath"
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
		"/路径/测试",
		"/ws;param=1", // 分号不改变 URL 结构，允许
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
			if got := sanitizeOutputPath(tc.input, "result/result"); got != tc.want {
				t.Errorf("sanitizeOutputPath(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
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
